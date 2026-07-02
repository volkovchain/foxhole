// Package contour инкапсулирует жизненный цикл «контура» Foxhole: инициализацию,
// разблокировку паролем входа/duress и сессию с защищённым в памяти DEK. Это единый
// источник правды для критичного пути (включая duress crypto-erase), общий для CLI и демона.
package contour

import (
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"

	"github.com/awnumar/memguard"

	"foxhole/internal/chat"
	"foxhole/internal/crypto"
	"foxhole/internal/links"
	"foxhole/internal/vault"
)

// ErrAlreadyInitialized — контур уже создан.
var ErrAlreadyInitialized = errors.New("contour: already initialized")

// Contour — расположение и параметры контура на диске.
type Contour struct {
	Dir    string
	Params crypto.KDFParams
}

// New создаёт описатель контура в каталоге dir с продакшн-параметрами KDF.
func New(dir string) *Contour {
	return &Contour{Dir: dir, Params: crypto.DefaultKDFParams}
}

func (c *Contour) keystorePath() string { return filepath.Join(c.Dir, "keystore.bin") }
func (c *Contour) vaultPath() string    { return filepath.Join(c.Dir, "vault.dat") }
func (c *Contour) chatPath() string     { return filepath.Join(c.Dir, "chat.dat") }
func (c *Contour) linksPath() string    { return filepath.Join(c.Dir, "links.dat") }

// Exists сообщает, инициализирован ли контур.
func (c *Contour) Exists() bool {
	_, err := os.Stat(c.keystorePath())
	return err == nil
}

// Init создаёт новый контур с паролем входа и duress-паролём. Срезы паролей вызывающий
// затирает сам после возврата.
func (c *Contour) Init(login, duress []byte) error {
	if c.Exists() {
		return ErrAlreadyInitialized
	}
	if err := os.MkdirAll(c.Dir, 0o700); err != nil {
		return err
	}
	ks, dek, err := crypto.Create(c.keystorePath(), login, duress, c.Params)
	if err != nil {
		return err
	}
	_ = ks
	defer crypto.Zero(dek)
	if _, err := vault.Create(c.vaultPath(), dek); err != nil {
		return err
	}
	if _, err := chat.Create(c.chatPath(), dek); err != nil {
		return err
	}
	if _, err := links.Create(c.linksPath(), dek); err != nil {
		return err
	}
	return nil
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
	lnk    *links.Store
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
		lnk, err := links.OpenOrCreate(c.linksPath(), buf.Bytes())
		if err != nil {
			buf.Destroy()
			return nil, Wrong, err
		}
		return &Session{c: c, ks: ks, dek: buf, vlt: vlt, cht: cht, lnk: lnk}, Normal, nil

	case crypto.Duress:
		_ = ks.Destroy()
		_ = crypto.SecureDelete(c.vaultPath())
		_ = crypto.SecureDelete(c.chatPath())
		_ = crypto.SecureDelete(c.linksPath()) // критично: ссылки — актив под duress crypto-erase
		decoy := make([]byte, 32)
		if _, err := rand.Read(decoy); err != nil {
			return nil, Wrong, err
		}
		newKs, newDek, err := crypto.Create(c.keystorePath(), password, decoy, c.Params)
		crypto.Zero(decoy)
		if err != nil {
			return nil, Wrong, err
		}
		buf := memguard.NewBufferFromBytes(newDek)
		vlt, err := vault.Create(c.vaultPath(), buf.Bytes())
		if err != nil {
			buf.Destroy()
			return nil, Wrong, err
		}
		cht, err := chat.Create(c.chatPath(), buf.Bytes())
		if err != nil {
			buf.Destroy()
			return nil, Wrong, err
		}
		lnk, err := links.Create(c.linksPath(), buf.Bytes())
		if err != nil {
			buf.Destroy()
			return nil, Wrong, err
		}
		return &Session{c: c, ks: newKs, dek: buf, vlt: vlt, cht: cht, lnk: lnk, duress: true}, Duress, nil

	default:
		return nil, Wrong, nil
	}
}

// Vault возвращает открытый vault сессии.
func (s *Session) Vault() *vault.Vault { return s.vlt }

// Chat возвращает открытое хранилище чата сессии.
func (s *Session) Chat() *chat.Store { return s.cht }

// Links возвращает открытое хранилище ссылок сессии.
func (s *Session) Links() *links.Store { return s.lnk }

// IsDuress сообщает, является ли сессия подменной (открыта duress-паролём).
func (s *Session) IsDuress() bool { return s.duress }

// ChangeLoginPassword меняет пароль входа (данные не затрагиваются).
func (s *Session) ChangeLoginPassword(newPw []byte) error {
	return s.ks.ChangeLoginPassword(s.dek.Bytes(), newPw)
}

// SetDuressPassword меняет duress-пароль.
func (s *Session) SetDuressPassword(newPw []byte) error {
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
	s.lnk = nil
}
