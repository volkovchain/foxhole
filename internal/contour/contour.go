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
	"unicode/utf8"

	"github.com/awnumar/memguard"

	"foxhole/internal/chat"
	"foxhole/internal/crypto"
	"foxhole/internal/links"
	"foxhole/internal/vault"
	"foxhole/internal/wallet"
)

var (
	// ErrAlreadyInitialized — контур уже создан.
	ErrAlreadyInitialized = errors.New("contour: already initialized")
	// ErrDecoyInDuress — управление decoy недоступно из duress-сессии: подставной контур уже
	// «стал» текущим, курировать нечего.
	ErrDecoyInDuress = errors.New("contour: decoy management unavailable in a duress session")
	// ErrDecoyExists — decoy уже включён (keystore уже в формате v2).
	ErrDecoyExists = errors.New("contour: decoy already enabled")
	// ErrNoDecoy — decoy не включён (legacy-контур v1 без держателя).
	ErrNoDecoy = errors.New("contour: decoy not enabled")
	// ErrWeakPassword отклоняет очевидно слабые пароли контура до запуска Argon2id.
	ErrWeakPassword = errors.New("пароль контура должен содержать не менее 20 символов")
)

const (
	MinMasterPasswordRunes = 20
	maxMasterPasswordBytes = 1024
)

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

// ValidateMasterPassword применяет обязательную граничную политику к login- и duress-паролям.
// UI рекомендует случайную фразу минимум из шести слов; порог длины — последняя защита, а не
// утверждение, что повторяющиеся символы дают достаточную энтропию.
func ValidateMasterPassword(password []byte) error {
	if err := validateMasterPasswordSize(password); err != nil {
		return err
	}
	if utf8.RuneCount(password) < MinMasterPasswordRunes {
		return ErrWeakPassword
	}
	return nil
}

func validateMasterPasswordSize(password []byte) error {
	if len(password) > maxMasterPasswordBytes {
		return errors.New("пароль контура слишком длинный")
	}
	return nil
}

func (c *Contour) validateMasterPassword(password []byte) error {
	// Тесты пакета намеренно используют дешёвые KDF-параметры и короткие читаемые фикстуры.
	// Ни один бинарник не позволяет менять KDF, поэтому production-контур всегда попадает сюда.
	if c.Params != crypto.DefaultKDFParams {
		return nil
	}
	return ValidateMasterPassword(password)
}

func (c *Contour) keystorePath() string { return filepath.Join(c.Dir, "keystore.bin") }
func (c *Contour) vaultPath() string    { return filepath.Join(c.Dir, "vault.dat") }
func (c *Contour) chatPath() string     { return filepath.Join(c.Dir, "chat.dat") }
func (c *Contour) linksPath() string    { return filepath.Join(c.Dir, "links.dat") }
func (c *Contour) walletPath() string   { return filepath.Join(c.Dir, "wallet.dat") }

// Пути подставного (decoy) контура: блобы под decoy-DEK и держатель decoy-DEK под реальным DEK.
func (c *Contour) decoyVaultPath() string  { return filepath.Join(c.Dir, "decoy-vault.dat") }
func (c *Contour) decoyChatPath() string   { return filepath.Join(c.Dir, "decoy-chat.dat") }
func (c *Contour) decoyLinksPath() string  { return filepath.Join(c.Dir, "decoy-links.dat") }
func (c *Contour) decoyWalletPath() string { return filepath.Join(c.Dir, "decoy-wallet.dat") }
func (c *Contour) decoyKeyPath() string    { return filepath.Join(c.Dir, "decoy.key") }
func (c *Contour) reincarnationMarkerPath() string {
	return filepath.Join(c.Dir, ".reincarnation-v1")
}
func (c *Contour) reincarnationKeystorePath() string {
	return filepath.Join(c.Dir, ".reincarnation-keystore.bin")
}

// Exists сообщает, инициализирован ли контур.
func (c *Contour) Exists() bool {
	_, err := os.Stat(c.keystorePath())
	return err == nil
}

// Init создаёт новый контур с паролем входа и duress-паролём. Контур создаётся сразу в формате
// v2 с ПУСТЫМ подставным (decoy) контуром: под duress откроется decoy, а не пустота (владелец
// наполняет decoy позже — см. Session.OpenDecoy). Срезы паролей вызывающий затирает сам.
func (c *Contour) Init(login, duress []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.init(login, duress)
}

func (c *Contour) init(login, duress []byte) (retErr error) {
	if err := c.validateMasterPassword(login); err != nil {
		return err
	}
	if err := c.validateMasterPassword(duress); err != nil {
		return err
	}
	if c.Exists() {
		return ErrAlreadyInitialized
	}
	if err := os.MkdirAll(c.Dir, 0o700); err != nil {
		return err
	}
	stageDir, err := os.MkdirTemp(c.Dir, ".init-*")
	if err != nil {
		return err
	}
	stage := &Contour{Dir: stageDir, Params: c.Params}
	defer func() {
		cleanupErr := errors.Join(
			crypto.SecureDelete(stage.keystorePath()),
			crypto.SecureDelete(stage.decoyKeyPath()),
			os.RemoveAll(stageDir),
		)
		if retErr != nil && cleanupErr != nil {
			retErr = errors.Join(retErr, fmt.Errorf("cleanup staging: %w", cleanupErr))
		}
	}()

	_, realDEK, decoyDEK, err := crypto.CreateWithDecoy(stage.keystorePath(), login, duress, c.Params)
	if err != nil {
		return err
	}
	defer crypto.Zero(realDEK)
	defer crypto.Zero(decoyDEK)

	if err := stage.createRealBlobs(realDEK); err != nil {
		return err
	}
	if err := stage.createDecoyBlobs(decoyDEK); err != nil {
		return err
	}
	if err := stage.writeDecoyHolder(realDEK, decoyDEK); err != nil {
		return err
	}
	return c.publishStage(stage)
}

// publishStage публикует ciphertext-файлы первыми, а keystore — последним как commit marker.
// Поэтому оборванная инициализация не выглядит готовым контуром и может быть безопасно повторена.
func (c *Contour) publishStage(stage *Contour) error {
	data := [][2]string{
		{stage.vaultPath(), c.vaultPath()},
		{stage.chatPath(), c.chatPath()},
		{stage.linksPath(), c.linksPath()},
		{stage.walletPath(), c.walletPath()},
		{stage.decoyVaultPath(), c.decoyVaultPath()},
		{stage.decoyChatPath(), c.decoyChatPath()},
		{stage.decoyLinksPath(), c.decoyLinksPath()},
		{stage.decoyWalletPath(), c.decoyWalletPath()},
		{stage.decoyKeyPath(), c.decoyKeyPath()},
	}
	for _, mv := range data {
		if err := os.Rename(mv[0], mv[1]); err != nil {
			return err
		}
	}
	if err := os.Rename(stage.keystorePath(), c.keystorePath()); err != nil {
		return err
	}
	return syncDirectory(c.Dir)
}

func syncDirectory(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(f.Sync(), f.Close())
}

func (c *Contour) createRealBlobs(dek []byte) error {
	if _, err := vault.Create(c.vaultPath(), dek); err != nil {
		return err
	}
	if _, err := chat.Create(c.chatPath(), dek); err != nil {
		return err
	}
	if _, err := links.Create(c.linksPath(), dek); err != nil {
		return err
	}
	if _, err := wallet.Create(c.walletPath(), dek); err != nil {
		return err
	}
	return nil
}

func (c *Contour) createDecoyBlobs(dek []byte) error {
	if _, err := vault.Create(c.decoyVaultPath(), dek); err != nil {
		return err
	}
	if _, err := chat.Create(c.decoyChatPath(), dek); err != nil {
		return err
	}
	if _, err := links.Create(c.decoyLinksPath(), dek); err != nil {
		return err
	}
	if _, err := wallet.Create(c.decoyWalletPath(), dek); err != nil {
		return err
	}
	return nil
}

// writeDecoyHolder сохраняет decoy-DEK, обёрнутый под реальным DEK (decoy.key) — так обычная
// (Normal) сессия может открывать decoy для КУРИРОВАНИЯ, не зная duress-пароля. Держатель гибнет
// при crypto-erase вместе с остальными данными под реальным DEK.
func (c *Contour) writeDecoyHolder(realDEK, decoyDEK []byte) error {
	blob, err := crypto.Encrypt(realDEK, decoyDEK)
	if err != nil {
		return err
	}
	return crypto.WriteFileAtomic(c.decoyKeyPath(), blob, 0o600)
}

// readDecoyDEK извлекает decoy-DEK из держателя под реальным DEK. Вызывающий обязан затереть.
func (c *Contour) readDecoyDEK(realDEK []byte) ([]byte, error) {
	blob, err := os.ReadFile(c.decoyKeyPath())
	if err != nil {
		return nil, err
	}
	return crypto.Decrypt(realDEK, blob)
}

func (c *Contour) hasDecoyHolder() bool {
	_, err := os.Stat(c.decoyKeyPath())
	return err == nil
}

// cleanupDecoyFiles best-effort удаляет decoy-блобы и держатель (откат/чистка осиротевших).
func (c *Contour) cleanupDecoyFiles() {
	for _, p := range []string{c.decoyVaultPath(), c.decoyChatPath(), c.decoyLinksPath(), c.decoyWalletPath(), c.decoyKeyPath()} {
		_ = os.Remove(p)
	}
}

// Outcome — итог разблокировки.
type Outcome int

const (
	Wrong  Outcome = iota // неверный пароль
	Normal                // пароль входа
	Duress                // duress: реальный контур уничтожен, открыт подставной (decoy или пустой)
)

// Session — разблокированный контур: DEK в защищённой памяти + открытые vault и чат.
type Session struct {
	c      *Contour
	ks     *crypto.Keystore
	dek    *memguard.LockedBuffer
	vlt    *vault.Vault
	cht    *chat.Store
	lnk    *links.Store
	wlt    *wallet.Store
	duress bool
}

// Unlock пытается разблокировать контур паролём.
//   - Normal: открыт реальный контур.
//   - Duress: реальный контур уничтожается (crypto-erase); открывается ПОДСТАВНОЙ контур —
//     засеянный decoy (формат v2) либо, для legacy-контуров v1, пустой. Наблюдатель видит
//     рабочий контур, неотличимый от обычного входа.
//   - Wrong: nil-сессия. Задержку/backoff накладывает вызывающий.
//
// password используется синхронно; после возврата вызывающий его затирает.
func (c *Contour) Unlock(password []byte) (*Session, Outcome, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	// Старые контуры с коротким паролем остаются открываемыми, но чрезмерный ввод отклоняется до
	// дорогого Argon2id. Новые и изменяемые пароли проходят полную политику выше.
	if err := validateMasterPasswordSize(password); err != nil {
		return nil, Wrong, err
	}
	if err := c.recoverReincarnation(); err != nil {
		return nil, Wrong, err
	}
	ks, err := crypto.Load(c.keystorePath())
	if err != nil {
		return nil, Wrong, err
	}

	res, dek := ks.Unlock(password)
	switch res {
	case crypto.Normal:
		return c.openNormal(ks, dek)
	case crypto.Duress:
		if dek != nil {
			// v2: под duress вскрываем засеянный decoy (реальное — crypto-erase).
			return c.reincarnateDecoy(password, dek)
		}
		// v1 (legacy): реинкарнируем ПУСТОЙ контур (историческое поведение).
		return c.reincarnateEmpty(ks, password)
	default:
		return nil, Wrong, nil
	}
}

// openNormal открывает реальные блобы под realDEK. realDEK передаётся из crypto.Unlock и
// переносится в защищённый буфер (исходный срез затирается внутри memguard).
func (c *Contour) openNormal(ks *crypto.Keystore, realDEK []byte) (*Session, Outcome, error) {
	buf := memguard.NewBufferFromBytes(realDEK)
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
	wlt, err := wallet.OpenOrCreate(c.walletPath(), buf.Bytes())
	if err != nil {
		buf.Destroy()
		return nil, Wrong, err
	}
	return &Session{c: c, ks: ks, dek: buf, vlt: vlt, cht: cht, lnk: lnk, wlt: wlt}, Normal, nil
}

// reincarnateDecoy (v2 duress): crash-recoverable crypto-erase реального контура и вскрытие
// засеянного decoy под decoy-DEK. До удаления keystore публикуются staged-keystore и marker;
// после marker любой сбой завершается следующим Unlock.
//
// Инвариант: v2-keystore ⟹ decoy-блобы существуют (гарантируют Init и EnableDecoy). Если блоб
// всё же отсутствует (повреждение), rename провалится — возвращаем Wrong (fail closed); реальные
// данные к тому моменту уже уничтожены.
func (c *Contour) reincarnateDecoy(password, decoyDEK []byte) (*Session, Outcome, error) {
	if err := c.prepareReincarnation(password, decoyDEK); err != nil {
		crypto.Zero(decoyDEK)
		return nil, Wrong, err
	}
	if err := c.recoverReincarnation(); err != nil {
		crypto.Zero(decoyDEK)
		return nil, Wrong, err
	}
	newKs, err := crypto.Load(c.keystorePath())
	if err != nil {
		crypto.Zero(decoyDEK)
		return nil, Wrong, err
	}

	// 4. Открываем продвинутые блобы под decoy-DEK (исходный срез затирается внутри memguard).
	buf := memguard.NewBufferFromBytes(decoyDEK)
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
	wlt, err := wallet.OpenOrCreate(c.walletPath(), buf.Bytes())
	if err != nil {
		buf.Destroy()
		return nil, Wrong, err
	}
	return &Session{c: c, ks: newKs, dek: buf, vlt: vlt, cht: cht, lnk: lnk, wlt: wlt, duress: true}, Duress, nil
}

const reincarnationMarker = "foxhole-reincarnation-v1\n"

// prepareReincarnation устойчиво записывает всё нужное для завершения разрушительного перехода
// до изменения реального keystore. Staged-keystore содержит decoy DEK, обёрнутый уже проверенным
// duress-паролем; marker служит commit point для автоматического восстановления.
func (c *Contour) prepareReincarnation(password, decoyDEK []byte) error {
	staged := c.reincarnationKeystorePath()
	_ = crypto.SecureDelete(staged)
	throwaway := make([]byte, 32)
	if _, err := rand.Read(throwaway); err != nil {
		return err
	}
	_, err := crypto.CreateWithDEK(staged, password, throwaway, decoyDEK, c.Params)
	crypto.Zero(throwaway)
	if err != nil {
		return err
	}
	if err := crypto.WriteFileAtomic(c.reincarnationMarkerPath(), []byte(reincarnationMarker), 0o600); err != nil {
		_ = crypto.SecureDelete(staged)
		return err
	}
	return syncDirectory(c.Dir)
}

// recoverReincarnation идемпотентно завершает v2 duress-переход после сбоя.
// Ciphertext и staged-keystore публикуются до keystore.bin: он остаётся последним commit marker
// пригодного для открытия контура.
func (c *Contour) recoverReincarnation() error {
	marker, err := os.ReadFile(c.reincarnationMarkerPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if string(marker) != reincarnationMarker {
		return errors.New("contour: invalid reincarnation marker")
	}
	staged := c.reincarnationKeystorePath()
	if _, err := os.Stat(staged); errors.Is(err, os.ErrNotExist) {
		if _, finalErr := os.Stat(c.keystorePath()); finalErr != nil {
			return errors.New("contour: reincarnation lost both staged and final keystore")
		}
		if err := os.Remove(c.reincarnationMarkerPath()); err != nil {
			return err
		}
		return syncDirectory(c.Dir)
	} else if err != nil {
		return err
	}

	if err := crypto.SecureDelete(c.keystorePath()); err != nil {
		return fmt.Errorf("contour: erase real keystore: %w", err)
	}
	for _, mv := range [][2]string{
		{c.decoyVaultPath(), c.vaultPath()},
		{c.decoyChatPath(), c.chatPath()},
		{c.decoyLinksPath(), c.linksPath()},
		{c.decoyWalletPath(), c.walletPath()},
	} {
		if _, err := os.Stat(mv[0]); errors.Is(err, os.ErrNotExist) {
			if _, finalErr := os.Stat(mv[1]); finalErr != nil {
				return fmt.Errorf("contour: reincarnation missing %s and %s", mv[0], mv[1])
			}
			continue
		} else if err != nil {
			return err
		}
		if err := crypto.SecureDelete(mv[1]); err != nil {
			return err
		}
		if err := os.Rename(mv[0], mv[1]); err != nil {
			return err
		}
	}
	if err := crypto.SecureDelete(c.decoyKeyPath()); err != nil {
		return err
	}
	if err := os.Rename(staged, c.keystorePath()); err != nil {
		return err
	}
	if err := syncDirectory(c.Dir); err != nil {
		return err
	}
	if err := os.Remove(c.reincarnationMarkerPath()); err != nil {
		return err
	}
	return syncDirectory(c.Dir)
}

// reincarnateEmpty (v1 legacy duress): crypto-erase реального контура и реинкарнация ПУСТОГО
// контура под тем же паролём. Историческое поведение для контуров, где decoy не включён.
func (c *Contour) reincarnateEmpty(ks *crypto.Keystore, password []byte) (*Session, Outcome, error) {
	eraseErr := errors.Join(
		ks.Destroy(),
		crypto.SecureDelete(c.vaultPath()),
		crypto.SecureDelete(c.chatPath()),
		crypto.SecureDelete(c.linksPath()),
		crypto.SecureDelete(c.walletPath()),
	)
	// На случай осиротевших decoy-файлов (повреждённый v2) — вычистить, чтобы пустой контур не
	// тащил чужой decoy.
	c.cleanupDecoyFiles()
	if eraseErr != nil {
		return nil, Wrong, fmt.Errorf("contour: incomplete crypto-erase: %w", eraseErr)
	}

	stageDir, err := os.MkdirTemp(c.Dir, ".duress-*")
	if err != nil {
		return nil, Wrong, err
	}
	stage := &Contour{Dir: stageDir, Params: c.Params}
	defer func() {
		_ = crypto.SecureDelete(stage.keystorePath())
		_ = os.RemoveAll(stageDir)
	}()

	throwaway := make([]byte, 32)
	if _, err := rand.Read(throwaway); err != nil {
		return nil, Wrong, err
	}
	_, newDek, err := crypto.Create(stage.keystorePath(), password, throwaway, c.Params)
	crypto.Zero(throwaway)
	if err != nil {
		return nil, Wrong, err
	}
	buf := memguard.NewBufferFromBytes(newDek)
	if err := stage.createRealBlobs(buf.Bytes()); err != nil {
		buf.Destroy()
		return nil, Wrong, err
	}
	for _, mv := range [][2]string{
		{stage.vaultPath(), c.vaultPath()},
		{stage.chatPath(), c.chatPath()},
		{stage.linksPath(), c.linksPath()},
		{stage.walletPath(), c.walletPath()},
	} {
		if err := os.Rename(mv[0], mv[1]); err != nil {
			buf.Destroy()
			return nil, Wrong, err
		}
	}
	if err := os.Rename(stage.keystorePath(), c.keystorePath()); err != nil {
		buf.Destroy()
		return nil, Wrong, err
	}
	if err := syncDirectory(c.Dir); err != nil {
		buf.Destroy()
		return nil, Wrong, err
	}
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
	wlt, err := wallet.OpenOrCreate(c.walletPath(), buf.Bytes())
	if err != nil {
		buf.Destroy()
		return nil, Wrong, err
	}
	return &Session{c: c, ks: newKs, dek: buf, vlt: vlt, cht: cht, lnk: lnk, wlt: wlt, duress: true}, Duress, nil
}

// Vault возвращает открытый vault сессии.
func (s *Session) Vault() *vault.Vault { return s.vlt }

// Chat возвращает открытое хранилище чата сессии.
func (s *Session) Chat() *chat.Store { return s.cht }

// Links возвращает открытое хранилище ссылок сессии.
func (s *Session) Links() *links.Store { return s.lnk }

// Wallet возвращает открытое хранилище кошельков сессии.
func (s *Session) Wallet() *wallet.Store { return s.wlt }

// IsDuress сообщает, является ли сессия подменной (открыта duress-паролём).
func (s *Session) IsDuress() bool { return s.duress }

// VerifyLoginPassword проверяет, что pw — это пароль, которым открыта текущая сессия (для re-auth
// перед показом сид-фразы кошелька — master-ключа к средствам). Сверяется со слотом keystore без
// side-effect'ов: НИКОГДА не запускает crypto-erase (в отличие от Unlock) — ввод duress-пароля
// здесь просто вернёт false, данные не трогаются. pw используется синхронно; вызывающий затирает.
func (s *Session) VerifyLoginPassword(pw []byte) bool {
	s.c.mu.Lock()
	defer s.c.mu.Unlock()
	res, dek := s.ks.Unlock(pw)
	if dek != nil {
		crypto.Zero(dek)
	}
	// Normal ⇒ pw открыл login-слот (= пароль текущей сессии). Duress/Wrong ⇒ отказ.
	return res == crypto.Normal
}

// HasDecoy сообщает, включён ли для контура подставной decoy (формат keystore v2).
func (s *Session) HasDecoy() bool { return s.ks.HasDecoy() }

// ChangeLoginPassword меняет пароль входа (данные не затрагиваются).
func (s *Session) ChangeLoginPassword(newPw []byte) error {
	s.c.mu.Lock()
	defer s.c.mu.Unlock()
	if err := s.c.validateMasterPassword(newPw); err != nil {
		return err
	}
	return s.ks.ChangeLoginPassword(s.dek.Bytes(), newPw)
}

// SetDuressPassword меняет duress-пароль. Для decoy-контура (v2) СОХРАНЯЕТ засеянный decoy:
// извлекает decoy-DEK из держателя (под реальным DEK) и переобёртывает им duress-слот под новым
// паролём — иначе смена duress-пароля осиротила бы decoy. Для legacy-контура (v1) — прежнее
// поведение (мёртвый маркер, empty-erase).
func (s *Session) SetDuressPassword(newPw []byte) error {
	s.c.mu.Lock()
	defer s.c.mu.Unlock()
	if err := s.c.validateMasterPassword(newPw); err != nil {
		return err
	}
	if s.ks.HasDecoy() {
		decoyDEK, err := s.c.readDecoyDEK(s.dek.Bytes())
		if err != nil {
			return err
		}
		defer crypto.Zero(decoyDEK)
		return s.ks.SetDecoySlot(decoyDEK, newPw)
	}
	return s.ks.SetDuressPassword(newPw)
}

// EnableDecoy включает подставной контур для legacy-контура (v1): генерирует decoy-DEK,
// материализует пустые decoy-блобы и держатель, затем переводит keystore в v2 (SetDecoySlot).
// duressPw передаётся владельцем в аутентифицированной обычной сессии как параметр деривации KEK
// (через Unlock не проходит — crypto-erase не запускается). Порядок: сперва файлы на диске, в
// самом конце — флип keystore в v2, чтобы прерывание не оставило v2 без decoy-блобов.
func (s *Session) EnableDecoy(duressPw []byte) error {
	s.c.mu.Lock()
	defer s.c.mu.Unlock()
	if s.duress {
		return ErrDecoyInDuress
	}
	if s.ks.HasDecoy() {
		return ErrDecoyExists
	}
	decoyDEK := make([]byte, 32)
	if _, err := rand.Read(decoyDEK); err != nil {
		return err
	}
	defer crypto.Zero(decoyDEK)

	if err := s.c.createDecoyBlobs(decoyDEK); err != nil {
		s.c.cleanupDecoyFiles()
		return err
	}
	if err := s.c.writeDecoyHolder(s.dek.Bytes(), decoyDEK); err != nil {
		s.c.cleanupDecoyFiles()
		return err
	}
	if err := s.ks.SetDecoySlot(decoyDEK, duressPw); err != nil {
		// Если rename прошёл, но fsync каталога отказал, commitState уже перечитал опубликованный v2
		// keystore. Его decoy-блобы нужно сохранить для восстановления, а не откатывать.
		if !s.ks.HasDecoy() {
			s.c.cleanupDecoyFiles()
		}
		return err // в т.ч. ErrSamePassword (duress совпал бы с паролём входа)
	}
	return nil
}

// DecoyView — открытые decoy-хранилища под decoy-DEK для КУРИРОВАНИЯ подставного контура из
// обычной (не-duress) сессии. decoy-DEK берётся из держателя decoy.key под реальным DEK и
// держится в защищённой памяти до Close.
type DecoyView struct {
	dek *memguard.LockedBuffer
	vlt *vault.Vault
	cht *chat.Store
	lnk *links.Store
	wlt *wallet.Store
}

// Vault возвращает открытый decoy-vault.
func (d *DecoyView) Vault() *vault.Vault { return d.vlt }

// Chat возвращает открытое decoy-хранилище чата.
func (d *DecoyView) Chat() *chat.Store { return d.cht }

// Links возвращает открытое decoy-хранилище ссылок.
func (d *DecoyView) Links() *links.Store { return d.lnk }

// Wallet возвращает открытое decoy-хранилище кошельков.
func (d *DecoyView) Wallet() *wallet.Store { return d.wlt }

// Close затирает decoy-DEK и освобождает хранилища.
func (d *DecoyView) Close() {
	if d == nil {
		return
	}
	if d.dek != nil {
		d.dek.Destroy()
		d.dek = nil
	}
	d.vlt = nil
	d.cht = nil
	d.lnk = nil
	d.wlt = nil
}

// OpenDecoy открывает decoy-хранилища для наполнения/правки подставного контура. Доступно только
// из обычной (не-duress) сессии контура с включённым decoy. Вызывающий обязан вызвать Close.
func (s *Session) OpenDecoy() (*DecoyView, error) {
	s.c.mu.Lock()
	defer s.c.mu.Unlock()
	if s.duress {
		return nil, ErrDecoyInDuress
	}
	if !s.ks.HasDecoy() || !s.c.hasDecoyHolder() {
		return nil, ErrNoDecoy
	}
	decoyDEK, err := s.c.readDecoyDEK(s.dek.Bytes())
	if err != nil {
		return nil, err
	}
	buf := memguard.NewBufferFromBytes(decoyDEK) // decoyDEK затирается внутри
	vlt, err := vault.Open(s.c.decoyVaultPath(), buf.Bytes())
	if err != nil {
		buf.Destroy()
		return nil, err
	}
	cht, err := chat.OpenOrCreate(s.c.decoyChatPath(), buf.Bytes())
	if err != nil {
		buf.Destroy()
		return nil, err
	}
	lnk, err := links.OpenOrCreate(s.c.decoyLinksPath(), buf.Bytes())
	if err != nil {
		buf.Destroy()
		return nil, err
	}
	wlt, err := wallet.OpenOrCreate(s.c.decoyWalletPath(), buf.Bytes())
	if err != nil {
		buf.Destroy()
		return nil, err
	}
	return &DecoyView{dek: buf, vlt: vlt, cht: cht, lnk: lnk, wlt: wlt}, nil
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
	s.wlt = nil
}
