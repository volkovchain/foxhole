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
//	slotA     slotLen  nonce||AEAD(KEK_login,  realDEK)
//	slotB     slotLen  nonce||AEAD(KEK_duress, payloadB)
//
// payloadB зависит от версии: v1 — фиксированный duressMarker (duress ⇒ empty-erase), v2 —
// настоящий decoy-DEK (duress вскрывает засеянный подставной контур). Раскладка и длины у обеих
// версий идентичны. Оба слота одинаковой длины и выглядят как случайный шум: по KDF/формату
// нельзя определить, какой из них «настоящий». Подробности — docs/04-crypto-design.md.
const (
	magic = "FOXHOLE1"
	// formatVer — legacy-формат: slotB = обёрнутый duressMarker (duress делает empty-erase).
	formatVer = 1
	// formatVerDecoy — decoy-формат: slotB = обёрнутый настоящий decoy-DEK (duress вскрывает
	// заранее засеянный подставной контур). Раскладка байт-в-байт совпадает с v1 — отличаются
	// лишь семантика slotB и байт версии. Версия служит и переключателем семантики, и
	// анти-downgrade гейтом: v1-бинарь на v2-keystore вернёт ErrUnsupportedVersion (fail closed),
	// а не «тихо» не сработавший duress.
	formatVerDecoy = 2

	saltLen   = 16
	dekLen    = 32
	markerLen = 32 // == dekLen, чтобы слоты были неотличимы по размеру
	headerLen = 8 + 1 + 4 + 4 + 1 + 4 + saltLen
	// slotLen = nonce(24) + plaintext(32) + tag(16) = 72
	slotLen = 24 + dekLen + 16
	fileLen = headerLen + 2*slotLen
)

// duressMarker — фиксированный полезный груз duress-слота в LEGACY-формате v1. Нужен лишь как
// детерминированный «не-ключ», который аутентифицируется под duress-KEK; как ключ не
// используется никогда. Знание маркера бесполезно без duress-пароля (слот зашифрован). В v2
// duress-слот вместо маркера несёт настоящий decoy-DEK; маркер остаётся для чтения/создания
// v1-контуров и для реинкарнации ПУСТОГО контура после duress (см. CreateWithDEK, contour.Unlock).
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
	maxKeystoreKDFTime    = 16
	maxKeystoreKDFMemory  = 256 * 1024 // KiB; заголовок не может вызвать неограниченную allocation
	maxKeystoreKDFThreads = 32
)

func validateKDFParams(p KDFParams) error {
	if p.Time < 1 || p.Time > maxKeystoreKDFTime {
		return fmt.Errorf("%w: time=%d", ErrInvalidKDFParams, p.Time)
	}
	if p.Threads < 1 || p.Threads > maxKeystoreKDFThreads {
		return fmt.Errorf("%w: threads=%d", ErrInvalidKDFParams, p.Threads)
	}
	if p.Memory < 8*uint32(p.Threads) || p.Memory > maxKeystoreKDFMemory {
		return fmt.Errorf("%w: memory=%d", ErrInvalidKDFParams, p.Memory)
	}
	if p.KeyLen != dekLen {
		return fmt.Errorf("%w: key length=%d", ErrInvalidKDFParams, p.KeyLen)
	}
	return nil
}

// Keystore — обёртка ключа данных, защищённая паролём входа и duress-паролем.
type Keystore struct {
	path    string
	version uint8 // formatVer (v1, marker) | formatVerDecoy (v2, decoy-DEK)
	params  KDFParams
	salt    []byte
	slotA   []byte // wrapped realDEK (login)
	slotB   []byte // wrapped payloadB: duressMarker (v1) | decoyDEK (v2)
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

// Create создаёт новый keystore по пути path со СЛУЧАЙНЫМ DEK, обёрнутым паролем входа и
// duress-паролем. Возвращает keystore и DEK (32 байта) — вызывающий обязан поместить DEK в
// защищённую память и затереть исходный срез после использования.
func Create(path string, loginPw, duressPw []byte, p KDFParams) (*Keystore, []byte, error) {
	dek := make([]byte, dekLen)
	if _, err := rand.Read(dek); err != nil {
		return nil, nil, err
	}
	ks, err := CreateWithDEK(path, loginPw, duressPw, dek, p)
	if err != nil {
		Zero(dek)
		return nil, nil, err
	}
	return ks, dek, nil
}

// CreateWithDEK создаёт keystore формата v1, оборачивающий УЖЕ ИЗВЕСТНЫЙ dek (например,
// восстановленный из бэкапа или decoy-DEK при реинкарнации после duress) паролем входа. Duress-слот
// несёт мёртвый маркер (duress ⇒ empty-erase). dek принадлежит вызывающему и НЕ затирается здесь.
// Инварианты те же, что у Create: пароли должны различаться, KeyLen и len(dek) == 32.
func CreateWithDEK(path string, loginPw, duressPw, dek []byte, p KDFParams) (*Keystore, error) {
	if subtle.ConstantTimeCompare(loginPw, duressPw) == 1 {
		return nil, ErrSamePassword
	}
	if err := validateKDFParams(p); err != nil {
		return nil, err
	}
	if len(dek) != dekLen {
		return nil, errors.New("keystore: invalid DEK length")
	}

	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}

	kekLogin := deriveKEK(loginPw, salt, p)
	defer Zero(kekLogin)
	kekDuress := deriveKEK(duressPw, salt, p)
	defer Zero(kekDuress)

	slotA, err := Encrypt(kekLogin, dek)
	if err != nil {
		return nil, err
	}
	slotB, err := Encrypt(kekDuress, duressMarker)
	if err != nil {
		return nil, err
	}

	ks := &Keystore{path: path, version: formatVer, params: p, salt: salt, slotA: slotA, slotB: slotB}
	if err := ks.write(); err != nil {
		return nil, err
	}
	return ks, nil
}

// CreateWithDecoy создаёт keystore формата v2 по пути path: slotA оборачивает СЛУЧАЙНЫЙ realDEK
// паролём входа, slotB оборачивает СЛУЧАЙНЫЙ decoy-DEK duress-паролём. Возвращает keystore, realDEK
// и decoyDEK (по 32 байта) — вызывающий помещает оба в защищённую память и затирает исходные срезы
// после использования. Пароли должны различаться; KeyLen == 32.
func CreateWithDecoy(path string, loginPw, duressPw []byte, p KDFParams) (*Keystore, []byte, []byte, error) {
	if subtle.ConstantTimeCompare(loginPw, duressPw) == 1 {
		return nil, nil, nil, ErrSamePassword
	}
	if err := validateKDFParams(p); err != nil {
		return nil, nil, nil, err
	}

	realDEK := make([]byte, dekLen)
	if _, err := rand.Read(realDEK); err != nil {
		return nil, nil, nil, err
	}
	decoyDEK := make([]byte, dekLen)
	if _, err := rand.Read(decoyDEK); err != nil {
		Zero(realDEK)
		return nil, nil, nil, err
	}

	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		Zero(realDEK)
		Zero(decoyDEK)
		return nil, nil, nil, err
	}

	kekLogin := deriveKEK(loginPw, salt, p)
	defer Zero(kekLogin)
	kekDuress := deriveKEK(duressPw, salt, p)
	defer Zero(kekDuress)

	slotA, err := Encrypt(kekLogin, realDEK)
	if err != nil {
		Zero(realDEK)
		Zero(decoyDEK)
		return nil, nil, nil, err
	}
	slotB, err := Encrypt(kekDuress, decoyDEK)
	if err != nil {
		Zero(realDEK)
		Zero(decoyDEK)
		return nil, nil, nil, err
	}

	ks := &Keystore{path: path, version: formatVerDecoy, params: p, salt: salt, slotA: slotA, slotB: slotB}
	if err := ks.write(); err != nil {
		Zero(realDEK)
		Zero(decoyDEK)
		return nil, nil, nil, err
	}
	return ks, realDEK, decoyDEK, nil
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
	ver := data[off]
	if ver != formatVer && ver != formatVerDecoy {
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

	return &Keystore{path: path, version: ver, params: p, salt: salt, slotA: slotA, slotB: slotB}, nil
}

// Unlock пробует разблокировать keystore паролем. Возможные исходы:
//   - Normal: возвращает realDEK (32 байта; вызывающий помещает его в защищённую память и
//     затирает).
//   - Duress (v2): возвращает decoy-DEK (32 байта) — вызывающий обязан выполнить crypto-erase
//     реального контура и вскрыть под этим ключом засеянные decoy-блобы (см. contour.Unlock).
//   - Duress (v1, legacy): возвращает nil — вызывающий выполняет crypto-erase и реинкарнирует
//     ПУСТОЙ контур (историческое поведение).
//   - Wrong: nil.
//
// Обе AEAD-проверки выполняются всегда (ветвление после), чтобы тайминг не выдавал, какой слот
// совпал. Ветвление по ks.version от пароля не зависит (версия — публичный байт заголовка).
// Основное время и так занимает Argon2id.
func (ks *Keystore) Unlock(password []byte) (UnlockResult, []byte) {
	kek := deriveKEK(password, ks.salt, ks.params)
	defer Zero(kek)

	ptA, errA := Decrypt(kek, ks.slotA)
	ptB, errB := Decrypt(kek, ks.slotB)

	switch {
	case errA == nil:
		// Пароль входа: slotA открылся, payload == realDEK.
		if errB == nil {
			Zero(ptB) // при различных паролях недостижимо; перестраховка
		}
		return Normal, ptA
	case errB == nil:
		// Duress-пароль: slotB открылся.
		if ks.version == formatVerDecoy {
			// v2: payload — настоящий decoy-DEK, отдаём его как ключ (НЕ затираем).
			return Duress, ptB
		}
		// v1 (legacy): payload обязан совпасть с маркером; иначе это повреждение слота.
		if subtle.ConstantTimeCompare(ptB, duressMarker) == 1 {
			Zero(ptB)
			return Duress, nil
		}
		Zero(ptB)
		return Wrong, nil
	default:
		// errA != nil и errB != nil — ни один слот не открылся.
		return Wrong, nil
	}
}

// ChangeLoginPassword переобёртывает DEK под новый пароль входа. Данные (vault) не
// затрагиваются. dek должен быть актуальным DEK (из успешного Unlock). Если новый пароль
// совпадает с duress-паролём — ErrSamePassword (иначе duress-слот «открывался» бы как вход).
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
	return ks.commitState(ks.version, slotA, ks.slotB)
}

// SetDuressPassword устанавливает новый duress-пароль для LEGACY-контура (v1): переобёртывает
// duress-слот фиксированным маркером и явно фиксирует версию v1 (duress ⇒ empty-erase). Для
// decoy-контуров (v2) используйте SetDecoySlot, сохраняющий decoy-DEK. Если новый duress
// совпадает с паролём входа — ErrSamePassword.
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
	return ks.commitState(formatVer, ks.slotA, slotB)
}

// SetDecoySlot оборачивает decoyDEK в duress-слот под duress-KEK = Argon2id(duressPw) и переводит
// keystore в формат v2. Используется и для ВКЛЮЧЕНИЯ decoy (миграция v1→v2), и для смены
// duress-пароля с СОХРАНЕНИЕМ уже засеянного decoy (вызывающий передаёт существующий decoyDEK,
// прочитанный из держателя под реальным DEK). decoyDEK — собственность вызывающего, здесь не
// затирается. Если duress-пароль открывал бы login-слот — ErrSamePassword.
func (ks *Keystore) SetDecoySlot(decoyDEK, duressPw []byte) error {
	if len(decoyDEK) != dekLen {
		return errors.New("keystore: invalid decoy DEK length")
	}
	kekDuress := deriveKEK(duressPw, ks.salt, ks.params)
	defer Zero(kekDuress)
	if _, err := Decrypt(kekDuress, ks.slotA); err == nil {
		return ErrSamePassword // duress совпал бы с паролём входа
	}
	slotB, err := Encrypt(kekDuress, decoyDEK)
	if err != nil {
		return err
	}
	return ks.commitState(formatVerDecoy, ks.slotA, slotB)
}

// commitState согласует объект в памяти с полным атомарным файлом, видимым после WriteFileAtomic.
// Это важно, если rename прошёл, но fsync каталога отказал: вызывающий получает ошибку, хотя на
// диске уже может быть новый файл.
func (ks *Keystore) commitState(version uint8, slotA, slotB []byte) error {
	oldVersion, oldA, oldB := ks.version, ks.slotA, ks.slotB
	ks.version, ks.slotA, ks.slotB = version, slotA, slotB
	if err := ks.write(); err != nil {
		if persisted, loadErr := Load(ks.path); loadErr == nil {
			ks.version = persisted.version
			ks.params = persisted.params
			ks.salt = persisted.salt
			ks.slotA = persisted.slotA
			ks.slotB = persisted.slotB
		} else {
			ks.version, ks.slotA, ks.slotB = oldVersion, oldA, oldB
		}
		return err
	}
	return nil
}

// Destroy выполняет crypto-erase keystore: уничтожает файл с обёрнутым DEK. После этого
// зашифрованные данные навсегда невосстановимы. Вызывающий дополнительно затирает DEK в RAM.
func (ks *Keystore) Destroy() error {
	return SecureDelete(ks.path)
}

// Path возвращает путь к файлу keystore.
func (ks *Keystore) Path() string { return ks.path }

// Version возвращает версию формата keystore (formatVer | formatVerDecoy).
func (ks *Keystore) Version() uint8 { return ks.version }

// HasDecoy сообщает, несёт ли duress-слот настоящий decoy-DEK (формат v2). Для v1 — false
// (duress делает empty-erase).
func (ks *Keystore) HasDecoy() bool { return ks.version == formatVerDecoy }

func (ks *Keystore) write() error {
	buf := make([]byte, 0, fileLen)
	buf = append(buf, magic...)
	buf = append(buf, ks.version)
	buf = binary.LittleEndian.AppendUint32(buf, ks.params.Time)
	buf = binary.LittleEndian.AppendUint32(buf, ks.params.Memory)
	buf = append(buf, ks.params.Threads)
	buf = binary.LittleEndian.AppendUint32(buf, ks.params.KeyLen)
	buf = append(buf, ks.salt...)
	buf = append(buf, ks.slotA...)
	buf = append(buf, ks.slotB...)
	return WriteFileAtomic(ks.path, buf, 0o600)
}
