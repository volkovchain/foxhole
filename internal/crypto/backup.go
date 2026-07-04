package crypto

import (
	"crypto/rand"
	"encoding/binary"
	"errors"

	"golang.org/x/crypto/chacha20poly1305"
)

// Формат бэкапа `.foxbak` (версионируемый, little-endian). Это автономный переносимый файл под
// ОТДЕЛЬНЫМ backup-паролём (независимым от входа/duress), который владелец хранит офлайн. Он
// осознанно ПЕРЕЖИВАЕТ duress crypto-erase — это цена за защиту от потери данных
// (см. docs/04-crypto-design.md §7, docs/02-threat-model.md §5.2).
//
//	┌─ header (открытый, но аутентифицируется как AAD) ──────────┐
//	│ magic     8 байт   "FOXBAK01"                              │
//	│ version   1 байт                                           │
//	│ kdf.Time  4 байта  uint32                                  │
//	│ kdf.Mem   4 байта  uint32 (KiB)                            │
//	│ kdf.Thr   1 байт   uint8                                   │
//	│ kdf.KeyL  4 байта  uint32 (== 32)                          │
//	│ salt     16 байт                                           │
//	├─ body ──────────────────────────────────────────────────  ┤
//	│ nonce(24) || AEAD( backupKEK, inner, AAD = header )        │
//	└─────────────────────────────────────────────────────────  ┘
//
// inner (plaintext ДО AEAD):
//
//	dek         32 байта
//	nSections    1 байт   uint8
//	× nSections: nameLen(1) | name | blobLen(4, uint32) | blob
//
// backupKEK = Argon2id(backupPw, salt, params). Заголовок связан как AAD → подмена версии,
// KDF-параметров или соли проваливает аутентификацию (анти-downgrade, tamper-evidence).
//
// Секции несут блобы контура (vault.dat/chat.dat/links.dat) ДОСЛОВНО — это уже ciphertext под
// dek. Экспорт их не расшифровывает: единственный секрет-plaintext на пути — сам dek. Знание dek
// + блобов = полный доступ к данным, поэтому весь inner обёрнут ещё и под backupKEK.
const (
	backupMagic = "FOXBAK01"
	backupVer   = 1

	// backupHeaderLen — длина фиксированного заголовка (8+1+4+4+1+4+16).
	backupHeaderLen = 8 + 1 + 4 + 4 + 1 + 4 + saltLen

	maxSections     = 16
	maxSectionBytes = 64 << 20  // 64 MiB на секцию
	maxInnerBytes   = 256 << 20 // 256 MiB на весь inner (анти-DoS при разборе)

	// Границы KDF-параметров из заголовка: не доверяем чужому файлу вслепую — Argon2id с
	// абсурдной памятью/итерациями исчерпал бы RAM/время ещё ДО провала AEAD-аутентификации
	// (deriveKEK выполняется до Open). Потолок с запасом над DefaultKDFParams (256 MiB/4/4)
	// под будущий ребаланс стоимости, но достаточно тесный, чтобы враждебный `.foxbak` не смог
	// заставить restore аллоцировать гигабайты.
	maxKDFMemoryKiB = 1 << 20 // 1 GiB
	maxKDFTime      = 16
	maxKDFThreads   = 16
)

var (
	// ErrBackupBadFormat — файл не является валидным `.foxbak` (магия/длины/структура).
	ErrBackupBadFormat = errors.New("backup: bad format")
	// ErrBackupUnsupportedVersion — неизвестная версия формата бэкапа.
	ErrBackupUnsupportedVersion = errors.New("backup: unsupported version")
	// ErrBackupTooLarge — заявленные размеры превышают лимиты (анти-DoS).
	ErrBackupTooLarge = errors.New("backup: payload too large")
)

// Section — именованный блоб контура в бэкапе (например, "vault.dat" → его ciphertext).
type Section struct {
	Name string
	Blob []byte
}

// ExportBackup собирает зашифрованные байты `.foxbak`: оборачивает dek и секции под backupKEK,
// выведенным из backupPw (Argon2id, параметры p). Блобы секций берутся ДОСЛОВНО и не
// расшифровываются. Внутренний буфер, содержащий dek, затирается перед возвратом; dek —
// собственность вызывающего (здесь не затирается).
func ExportBackup(dek []byte, secs []Section, backupPw []byte, p KDFParams) ([]byte, error) {
	if len(dek) != dekLen {
		return nil, errors.New("backup: invalid DEK length")
	}
	// Параметры KDF должны укладываться в те же границы, что проверяет разбор — иначе экспорт молча
	// создал бы `.foxbak`, который ImportBackup/Restore потом отвергнет (нерасшифровываемый бэкап).
	if !kdfParamsInRange(p) {
		return nil, errors.New("backup: KDF params out of supported range")
	}
	if len(secs) > maxSections {
		return nil, ErrBackupTooLarge
	}
	total := dekLen + 1
	for _, s := range secs {
		if len(s.Name) == 0 || len(s.Name) > 255 {
			return nil, errors.New("backup: invalid section name")
		}
		if len(s.Blob) > maxSectionBytes {
			return nil, ErrBackupTooLarge
		}
		total += 1 + len(s.Name) + 4 + len(s.Blob)
	}
	if total > maxInnerBytes { // симметрично разбору: не создаём того, что не сможем восстановить
		return nil, ErrBackupTooLarge
	}

	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}

	header := make([]byte, 0, backupHeaderLen)
	header = append(header, backupMagic...)
	header = append(header, backupVer)
	header = binary.LittleEndian.AppendUint32(header, p.Time)
	header = binary.LittleEndian.AppendUint32(header, p.Memory)
	header = append(header, p.Threads)
	header = binary.LittleEndian.AppendUint32(header, p.KeyLen)
	header = append(header, salt...)

	inner := buildInner(dek, secs)
	defer Zero(inner) // inner содержит dek

	kek := deriveKEK(backupPw, salt, p)
	defer Zero(kek)

	body, err := EncryptAD(kek, inner, header)
	if err != nil {
		return nil, err
	}

	out := make([]byte, 0, len(header)+len(body))
	out = append(out, header...)
	out = append(out, body...)
	return out, nil
}

// ImportBackup разбирает и расшифровывает `.foxbak` под backupPw. Возвращает восстановленный
// dek (вызывающий оборачивает его в новый keystore через CreateWithDEK и затирает после) и
// секции (ciphertext-блобы, пишутся на диск как есть). Неверный пароль, повреждение или
// подмена → fail closed (ErrDecrypt / ErrBackup*).
func ImportBackup(data, backupPw []byte) ([]byte, []Section, error) {
	header, salt, p, body, err := parseBackupHeader(data)
	if err != nil {
		return nil, nil, err
	}
	kek := deriveKEK(backupPw, salt, p)
	defer Zero(kek)

	inner, err := DecryptAD(kek, body, header)
	if err != nil {
		return nil, nil, err // ErrDecrypt — неверный пароль либо повреждение/подмена
	}
	defer Zero(inner) // inner содержит dek

	return parseInner(inner)
}

// buildInner сериализует inner-payload (dek + секции). Вызывающий обязан затереть результат.
func buildInner(dek []byte, secs []Section) []byte {
	n := dekLen + 1
	for _, s := range secs {
		n += 1 + len(s.Name) + 4 + len(s.Blob)
	}
	inner := make([]byte, 0, n)
	inner = append(inner, dek...)
	inner = append(inner, byte(len(secs)))
	for _, s := range secs {
		inner = append(inner, byte(len(s.Name)))
		inner = append(inner, s.Name...)
		inner = binary.LittleEndian.AppendUint32(inner, uint32(len(s.Blob)))
		inner = append(inner, s.Blob...)
	}
	return inner
}

// parseBackupHeader разбирает и валидирует заголовок `.foxbak`. Чистая функция: без ФС и без
// крипто-операций, на любом входе возвращает результат или error, но НЕ паникует (fuzz-friendly,
// как parseKeystore). Возвращаемые header/salt/body — срезы поверх data. KDF-параметры
// ограничены сверху, чтобы deriveKEK по чужому файлу не съел RAM/время (Argon2id — до AEAD).
func parseBackupHeader(data []byte) (header, salt []byte, p KDFParams, body []byte, err error) {
	minLen := backupHeaderLen + chacha20poly1305.NonceSizeX + chacha20poly1305.Overhead
	if len(data) < minLen {
		return nil, nil, KDFParams{}, nil, ErrBackupBadFormat
	}
	off := 0
	if string(data[off:off+8]) != backupMagic {
		return nil, nil, KDFParams{}, nil, ErrBackupBadFormat
	}
	off += 8
	if data[off] != backupVer {
		return nil, nil, KDFParams{}, nil, ErrBackupUnsupportedVersion
	}
	off++
	p.Time = binary.LittleEndian.Uint32(data[off:])
	off += 4
	p.Memory = binary.LittleEndian.Uint32(data[off:])
	off += 4
	p.Threads = data[off]
	off++
	p.KeyLen = binary.LittleEndian.Uint32(data[off:])
	off += 4
	salt = data[off : off+saltLen]
	off += saltLen

	// Санити-границы: отсекают абсурдные и вырожденные параметры до вызова Argon2id.
	if !kdfParamsInRange(p) {
		return nil, nil, KDFParams{}, nil, ErrBackupBadFormat
	}

	header = data[:backupHeaderLen]
	body = data[backupHeaderLen:]
	return header, salt, p, body, nil
}

// kdfParamsInRange сообщает, укладываются ли параметры Argon2id в поддерживаемые форматом границы:
// не вырожденные и не настолько большие, чтобы restore чужого файла исчерпал RAM/время (Argon2id
// выполняется ДО AEAD-аутентификации). Общая проверка для parseBackupHeader (fail closed при
// разборе) и ExportBackup (fail loud при создании) — чтобы экспорт и импорт были симметричны.
func kdfParamsInRange(p KDFParams) bool {
	return p.KeyLen == dekLen &&
		p.Time >= 1 && p.Time <= maxKDFTime &&
		p.Threads >= 1 && p.Threads <= maxKDFThreads &&
		p.Memory >= 1 && p.Memory <= maxKDFMemoryKiB
}

// parseInner разбирает расшифрованный inner-payload в dek и секции. Строго проверяет длины
// (никакого выхода за границы, никакого хвостового мусора) и не паникует на любом входе. dek и
// блобы копируются в собственные срезы, т.к. исходный inner будет затёрт вызывающим.
func parseInner(inner []byte) ([]byte, []Section, error) {
	if len(inner) > maxInnerBytes {
		return nil, nil, ErrBackupTooLarge
	}
	if len(inner) < dekLen+1 {
		return nil, nil, ErrBackupBadFormat
	}
	off := 0
	dek := make([]byte, dekLen)
	copy(dek, inner[off:off+dekLen])
	off += dekLen

	nSecs := int(inner[off])
	off++
	if nSecs > maxSections {
		Zero(dek)
		return nil, nil, ErrBackupTooLarge
	}

	secs := make([]Section, 0, nSecs)
	for range nSecs {
		if off+1 > len(inner) {
			Zero(dek)
			return nil, nil, ErrBackupBadFormat
		}
		nameLen := int(inner[off])
		off++
		if off+nameLen+4 > len(inner) {
			Zero(dek)
			return nil, nil, ErrBackupBadFormat
		}
		name := string(inner[off : off+nameLen])
		off += nameLen
		blobLen32 := binary.LittleEndian.Uint32(inner[off:])
		off += 4
		if blobLen32 > maxSectionBytes { // после проверки безопасно приводить к int
			Zero(dek)
			return nil, nil, ErrBackupBadFormat
		}
		blobLen := int(blobLen32)
		if off+blobLen > len(inner) {
			Zero(dek)
			return nil, nil, ErrBackupBadFormat
		}
		blob := make([]byte, blobLen)
		copy(blob, inner[off:off+blobLen])
		off += blobLen
		secs = append(secs, Section{Name: name, Blob: blob})
	}
	if off != len(inner) {
		Zero(dek)
		return nil, nil, ErrBackupBadFormat // хвостовой мусор
	}
	return dek, secs, nil
}
