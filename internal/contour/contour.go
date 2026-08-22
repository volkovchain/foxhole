// Package contour инкапсулирует жизненный цикл «контура» Foxhole: инициализацию,
// разблокировку паролем входа/duress и сессию с защищённым в памяти DEK. Это единый
// источник правды для критичного пути (включая duress crypto-erase), общий для CLI и демона.
package contour

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/awnumar/memguard"

	"foxhole/internal/chat"
	"foxhole/internal/crypto"
	"foxhole/internal/vault"
)

// ErrAlreadyInitialized — контур уже создан.
var ErrAlreadyInitialized = errors.New("contour: already initialized")

// Contour — расположение и параметры контура на диске.
type Contour struct {
	Dir    string
	Params crypto.KDFParams
	mu     sync.Mutex
}

// New создаёт описатель контура в каталоге dir с продакшн-параметрами KDF.
func New(dir string) *Contour {
	return &Contour{Dir: dir, Params: crypto.DefaultKDFParams}
}

func (c *Contour) keystorePath() string { return filepath.Join(c.Dir, "keystore.bin") }
func (c *Contour) vaultPath() string    { return filepath.Join(c.Dir, "vault.dat") }
func (c *Contour) chatPath() string     { return filepath.Join(c.Dir, "chat.dat") }

// Exists сообщает, инициализирован ли контур.
func (c *Contour) Exists() bool {
	_, err := os.Stat(c.keystorePath())
	return err == nil
}

// Init создаёт новый контур с паролем входа и duress-паролём. Срезы паролей вызывающий
// затирает сам после возврата.
func (c *Contour) Init(login, duress []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.Exists() {
		return ErrAlreadyInitialized
	}
	dek, err := c.createFresh(login, duress)
	if err != nil {
		return err
	}
	defer crypto.Zero(dek)
	return nil
}

// createFresh создаёт согласованный набор keystore/vault/chat во временном каталоге и
// публикует keystore последним как commit marker. При ошибке Exists остаётся false, поэтому
// setup можно безопасно повторить. Вызывающий обязан затереть возвращённый DEK.
func (c *Contour) createFresh(login, duress []byte) (dek []byte, retErr error) {
	if err := os.MkdirAll(c.Dir, 0o700); err != nil {
		return nil, err
	}
	stage, err := os.MkdirTemp(c.Dir, ".foxhole-init-*")
	if err != nil {
		return nil, err
	}
	stageKS := filepath.Join(stage, "keystore.bin")
	defer func() {
		cleanupErr := errors.Join(crypto.SecureDelete(stageKS), os.RemoveAll(stage))
		if cleanupErr != nil {
			crypto.Zero(dek)
			dek = nil
			retErr = errors.Join(retErr, fmt.Errorf("contour: cleanup staging: %w", cleanupErr))
		}
	}()

	_, dek, err = crypto.Create(stageKS, login, duress, c.Params)
	if err != nil {
		return nil, err
	}
	if _, err := vault.Create(filepath.Join(stage, "vault.dat"), dek); err != nil {
		crypto.Zero(dek)
		return nil, err
	}
	if _, err := chat.Create(filepath.Join(stage, "chat.dat"), dek); err != nil {
		crypto.Zero(dek)
		return nil, err
	}

	// Data-файлы публикуются первыми. Пока keystore отсутствует, неполный набор не считается
	// инициализированным и будет безопасно заменён следующим Init.
	for _, name := range []string{"vault.dat", "chat.dat", "keystore.bin"} {
		if err := os.Rename(filepath.Join(stage, name), filepath.Join(c.Dir, name)); err != nil {
			crypto.Zero(dek)
			return nil, err
		}
	}
	if err := syncDirectory(c.Dir); err != nil {
		crypto.Zero(dek)
		return nil, err
	}
	return dek, nil
}

func syncDirectory(path string) error {
	d, err := os.Open(path)
	if err != nil {
		return err
	}
	if err := d.Sync(); err != nil {
		_ = d.Close()
		return err
	}
	return d.Close()
}

// Outcome — итог разблокировки.
type Outcome int

const (
	Wrong  Outcome = iota // неверный пароль
	Normal                // пароль входа
	Duress                // duress: реальный контур уничтожен, возвращён пустой подменный
)

// Session — разблокированный контур: DEK в защищённой памяти + открытые vault и чат.
type Session struct {
	c      *Contour
	ks     *crypto.Keystore
	dek    *memguard.LockedBuffer
	vlt    *vault.Vault
	cht    *chat.Store
	duress bool
}

// Unlock пытается разблокировать контур паролём.
//   - Normal: открыт реальный vault.
//   - Duress: реальный контур уничтожается (crypto-erase) и реинкарнируется ПУСТЫМ под тем
//     же паролём; возвращается пустая, но рабочая сессия — наблюдатель не отличит от «тут пусто».
//   - Wrong: nil-сессия. Задержку/backoff накладывает вызывающий.
//
// password используется синхронно; после возврата вызывающий его затирает.
func (c *Contour) Unlock(password []byte) (*Session, Outcome, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	ks, err := crypto.Load(c.keystorePath())
	if err != nil {
		return nil, Wrong, err
	}

	res, dek := ks.Unlock(password)
	switch res {
	case crypto.Normal:
		buf := memguard.NewBufferFromBytes(dek) // dek затирается внутри
		vlt, err := vault.Open(c.vaultPath(), buf.Bytes())
		if err != nil {
			buf.Destroy()
			return nil, Wrong, err
		}
		cht, err := chat.OpenOrCreate(c.chatPath(), buf.Bytes())
		if err != nil {
			buf.Destroy()
			return nil, Wrong, err
		}
		return &Session{c: c, ks: ks, dek: buf, vlt: vlt, cht: cht}, Normal, nil

	case crypto.Duress:
		eraseErr := errors.Join(
			ks.Destroy(),
			crypto.SecureDelete(c.vaultPath()),
			crypto.SecureDelete(c.chatPath()),
		)
		decoy := make([]byte, 32)
		if _, err := rand.Read(decoy); err != nil {
			return nil, Wrong, err
		}
		newDek, err := c.createFresh(password, decoy)
		crypto.Zero(decoy)
		if err != nil {
			return nil, Wrong, errors.Join(eraseErr, err)
		}
		if eraseErr != nil {
			crypto.Zero(newDek)
			return nil, Wrong, fmt.Errorf("contour: duress erase incomplete: %w", eraseErr)
		}
		buf := memguard.NewBufferFromBytes(newDek)
		newKs, err := crypto.Load(c.keystorePath())
		if err != nil {
			buf.Destroy()
			return nil, Wrong, err
		}
		vlt, err := vault.Open(c.vaultPath(), buf.Bytes())
		if err != nil {
			buf.Destroy()
			return nil, Wrong, err
		}
		cht, err := chat.Open(c.chatPath(), buf.Bytes())
		if err != nil {
			buf.Destroy()
			return nil, Wrong, err
		}
		return &Session{c: c, ks: newKs, dek: buf, vlt: vlt, cht: cht, duress: true}, Duress, nil

	default:
		return nil, Wrong, nil
	}
}

// Vault возвращает открытый vault сессии.
func (s *Session) Vault() *vault.Vault { return s.vlt }

// Chat возвращает открытое хранилище чата сессии.
func (s *Session) Chat() *chat.Store { return s.cht }

// IsDuress сообщает, является ли сессия подменной (открыта duress-паролём).
func (s *Session) IsDuress() bool { return s.duress }

// ChangeLoginPassword меняет пароль входа (данные не затрагиваются).
func (s *Session) ChangeLoginPassword(newPw []byte) error {
	s.c.mu.Lock()
	defer s.c.mu.Unlock()
	return s.ks.ChangeLoginPassword(s.dek.Bytes(), newPw)
}

// SetDuressPassword меняет duress-пароль.
func (s *Session) SetDuressPassword(newPw []byte) error {
	s.c.mu.Lock()
	defer s.c.mu.Unlock()
	return s.ks.SetDuressPassword(newPw)
}

// Close затирает и освобождает секретный материал сессии.
func (s *Session) Close() {
	if s == nil {
		return
	}
	if s.dek != nil {
		s.dek.Destroy()
		s.dek = nil
	}
	s.vlt = nil
	s.cht = nil
}
