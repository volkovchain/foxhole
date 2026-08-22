package crypto

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"os"

	"golang.org/x/crypto/argon2"
)

// Формат keystore.bin (фиксированная длина, little-endian):
//
//	magic     8 байт   "FOXHOLE1"
//	version   1 байт
//	kdf.Time  4 байта  uint32
//	kdf.Mem   4 байта  uint32 (KiB)
//	kdf.Thr   1 байт   uint8
//	kdf.KeyL  4 байта  uint32
//	salt      16 байт
//	slotA     slotLen  nonce||AEAD(KEK_login,  DEK)
//	slotB     slotLen  nonce||AEAD(KEK_duress, duressMarker)
//
// Оба слота одинаковой длины и выглядят как случайный шум: по KDF/формату нельзя
// определить, какой из них «настоящий». Подробности — docs/04-crypto-design.md.
const (
	magic     = "FOXHOLE1"
	formatVer = 1

	saltLen   = 16
	dekLen    = 32
	markerLen = 32 // == dekLen, чтобы слоты были неотличимы по размеру
	headerLen = 8 + 1 + 4 + 4 + 1 + 4 + saltLen
	// slotLen = nonce(24) + plaintext(32) + tag(16) = 72
	slotLen = 24 + dekLen + 16
	fileLen = headerLen + 2*slotLen
)

// duressMarker — фиксированный полезный груз duress-слота. Нужен лишь как
// детерминированный «не-ключ», который аутентифицируется под duress-KEK. Как ключ
// не используется никогда. Знание маркера бесполезно без duress-пароля (слот зашифрован).
var duressMarker = []byte("FOXHOLE-DURESS-SLOT-v1\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00")

var (
	// ErrSamePassword — пароль входа и duress-пароль совпадают (запрещено).
	ErrSamePassword = errors.New("keystore: login and duress passwords must differ")
	// ErrBadFormat — файл не является валидным keystore.
	ErrBadFormat = errors.New("keystore: bad format")
	// ErrUnsupportedVersion — неизвестная версия формата.
	ErrUnsupportedVersion = errors.New("keystore: unsupported version")
	// ErrInvalidKDFParams — параметры Argon2id вне безопасных/поддерживаемых границ.
	ErrInvalidKDFParams = errors.New("keystore: invalid KDF parameters")
)

func init() {
	if len(duressMarker) != markerLen {
		panic("crypto: duressMarker length mismatch")
	}
}

// KDFParams — параметры Argon2id, хранятся в заголовке keystore (forward-compat).
type KDFParams struct {
	Time    uint32 // число итераций
	Memory  uint32 // KiB
	Threads uint8
	KeyLen  uint32 // длина выводимого ключа (должна быть 32)
}

// DefaultKDFParams — продакшн-параметры (~256 MiB). Тюнить под целевое железо (M0).
var DefaultKDFParams = KDFParams{
	Time:    4,
	Memory:  256 * 1024, // 256 MiB
	Threads: 4,
	KeyLen:  dekLen,
}

const (
	maxKDFTime    = 16
	maxKDFMemory  = 256 * 1024 // 256 MiB, KiB units; заголовок не может раздуть allocation
	maxKDFThreads = 32
)

func validateKDFParams(p KDFParams) error {
	if p.Time < 1 || p.Time > maxKDFTime {
		return fmt.Errorf("%w: time=%d", ErrInvalidKDFParams, p.Time)
	}
	if p.Threads < 1 || p.Threads > maxKDFThreads {
		return fmt.Errorf("%w: threads=%d", ErrInvalidKDFParams, p.Threads)
	}
	if p.Memory < 8*uint32(p.Threads) || p.Memory > maxKDFMemory {
		return fmt.Errorf("%w: memory=%d", ErrInvalidKDFParams, p.Memory)
	}
	if p.KeyLen != dekLen {
		return fmt.Errorf("%w: key length=%d", ErrInvalidKDFParams, p.KeyLen)
	}
	return nil
}

// Keystore — обёртка ключа данных, защищённая паролем входа и duress-паролем.
type Keystore struct {
	path   string
	params KDFParams
	salt   []byte
	slotA  []byte // wrapped DEK (login)
	slotB  []byte // wrapped marker (duress)
}

// UnlockResult — итог попытки разблокировки.
type UnlockResult int

const (
	Wrong  UnlockResult = iota // неверный пароль
	Normal                     // пароль входа: DEK разблокирован
	Duress                     // duress-пароль: вызывающий обязан выполнить crypto-erase
)

func deriveKEK(password, salt []byte, p KDFParams) []byte {
	return argon2.IDKey(password, salt, p.Time, p.Memory, p.Threads, p.KeyLen)
}

// Create создаёт новый keystore по пути path с паролем входа и duress-паролем.
// Возвращает keystore и DEK (32 байта) — вызывающий обязан поместить DEK в защищённую
// память и затереть исходный срез после использования.
func Create(path string, loginPw, duressPw []byte, p KDFParams) (*Keystore, []byte, error) {
	if subtle.ConstantTimeCompare(loginPw, duressPw) == 1 {
		return nil, nil, ErrSamePassword
	}
	if err := validateKDFParams(p); err != nil {
		return nil, nil, err
	}

	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return nil, nil, err
	}
	dek := make([]byte, dekLen)
	if _, err := rand.Read(dek); err != nil {
		return nil, nil, err
	}

	kekLogin := deriveKEK(loginPw, salt, p)
	defer Zero(kekLogin)
	kekDuress := deriveKEK(duressPw, salt, p)
	defer Zero(kekDuress)

	slotA, err := Encrypt(kekLogin, dek)
	if err != nil {
		Zero(dek)
		return nil, nil, err
	}
	slotB, err := Encrypt(kekDuress, duressMarker)
	if err != nil {
		Zero(dek)
		return nil, nil, err
	}

	ks := &Keystore{path: path, params: p, salt: salt, slotA: slotA, slotB: slotB}
	if err := ks.write(); err != nil {
		Zero(dek)
		return nil, nil, err
	}
	return ks, dek, nil
}

// Load читает keystore с диска (без разблокировки).
func Load(path string) (*Keystore, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return parseKeystore(path, data)
}

// parseKeystore разбирает байты keystore фиксированного формата. Чистая функция (без ФС) —
// удобна для fuzz: на любом входе обязана вернуть (*Keystore, nil) либо (nil, error), но
// никогда не паниковать.
func parseKeystore(path string, data []byte) (*Keystore, error) {
	if len(data) != fileLen {
		return nil, ErrBadFormat
	}
	off := 0
	if string(data[off:off+8]) != magic {
		return nil, ErrBadFormat
	}
	off += 8
	if data[off] != formatVer {
		return nil, ErrUnsupportedVersion
	}
	off++
	var p KDFParams
	p.Time = binary.LittleEndian.Uint32(data[off:])
	off += 4
	p.Memory = binary.LittleEndian.Uint32(data[off:])
	off += 4
	p.Threads = data[off]
	off++
	p.KeyLen = binary.LittleEndian.Uint32(data[off:])
	off += 4
	if err := validateKDFParams(p); err != nil {
		return nil, errors.Join(ErrBadFormat, err)
	}
	salt := make([]byte, saltLen)
	copy(salt, data[off:off+saltLen])
	off += saltLen
	slotA := make([]byte, slotLen)
	copy(slotA, data[off:off+slotLen])
	off += slotLen
	slotB := make([]byte, slotLen)
	copy(slotB, data[off:off+slotLen])

	return &Keystore{path: path, params: p, salt: salt, slotA: slotA, slotB: slotB}, nil
}

// Unlock пробует разблокировать keystore паролем. При Normal возвращает DEK (32 байта;
// вызывающий помещает его в защищённую память и затирает). При Duress возвращает nil DEK —
// вызывающий обязан немедленно вызвать Destroy(). При Wrong — nil.
//
// Обе AEAD-проверки выполняются всегда (ветвление после), чтобы тайминг не выдавал,
// какой слот совпал. Основное время и так занимает Argon2id.
func (ks *Keystore) Unlock(password []byte) (UnlockResult, []byte) {
	kek := deriveKEK(password, ks.salt, ks.params)
	defer Zero(kek)

	ptA, errA := Decrypt(kek, ks.slotA)
	ptB, errB := Decrypt(kek, ks.slotB)

	switch {
	case errA == nil:
		if errB == nil {
			Zero(ptB)
		}
		return Normal, ptA // ptA == DEK
	case errB == nil && subtle.ConstantTimeCompare(ptB, duressMarker) == 1:
		Zero(ptB)
		return Duress, nil
	default:
		// errA здесь гарантированно != nil (иначе сработал бы первый case), ptA == nil.
		// errB может быть nil лишь при повреждении duress-слота (маркер не совпал) — затираем.
		if errB == nil {
			Zero(ptB)
		}
		return Wrong, nil
	}
}

// ChangeLoginPassword переобёртывает DEK под новый пароль входа. Данные (vault) не
// затрагиваются. dek должен быть актуальным DEK (из успешного Unlock). Если новый пароль
// совпадает с duress-паролем — ErrSamePassword (иначе duress-слот «открывался» бы как вход).
func (ks *Keystore) ChangeLoginPassword(dek, newLoginPw []byte) error {
	if len(dek) != dekLen {
		return errors.New("keystore: invalid DEK length")
	}
	kekNew := deriveKEK(newLoginPw, ks.salt, ks.params)
	defer Zero(kekNew)
	if _, err := Decrypt(kekNew, ks.slotB); err == nil {
		return ErrSamePassword // совпал бы с duress-слотом
	}
	slotA, err := Encrypt(kekNew, dek)
	if err != nil {
		return err
	}
	ks.slotA = slotA
	return ks.write()
}

// SetDuressPassword устанавливает новый duress-пароль (переобёртывает duress-слот).
// Если новый duress совпадает с паролем входа — ErrSamePassword.
func (ks *Keystore) SetDuressPassword(newDuressPw []byte) error {
	kekNew := deriveKEK(newDuressPw, ks.salt, ks.params)
	defer Zero(kekNew)
	if _, err := Decrypt(kekNew, ks.slotA); err == nil {
		return ErrSamePassword // совпал бы с login-слотом
	}
	slotB, err := Encrypt(kekNew, duressMarker)
	if err != nil {
		return err
	}
	ks.slotB = slotB
	return ks.write()
}

// Destroy выполняет crypto-erase keystore: уничтожает файл с обёрнутым DEK. После этого
// зашифрованные данные навсегда невосстановимы. Вызывающий дополнительно затирает DEK в RAM.
func (ks *Keystore) Destroy() error {
	return SecureDelete(ks.path)
}

// Path возвращает путь к файлу keystore.
func (ks *Keystore) Path() string { return ks.path }

func (ks *Keystore) write() error {
	buf := make([]byte, 0, fileLen)
	buf = append(buf, magic...)
	buf = append(buf, formatVer)
	buf = binary.LittleEndian.AppendUint32(buf, ks.params.Time)
	buf = binary.LittleEndian.AppendUint32(buf, ks.params.Memory)
	buf = append(buf, ks.params.Threads)
	buf = binary.LittleEndian.AppendUint32(buf, ks.params.KeyLen)
	buf = append(buf, ks.salt...)
	buf = append(buf, ks.slotA...)
	buf = append(buf, ks.slotB...)
	return WriteFileAtomic(ks.path, buf, 0o600)
}
