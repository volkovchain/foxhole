package crypto

import (
	"bytes"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"
)

// sampleSections — типичный набор блобов контура (содержимое произвольное: экспорт их не
// интерпретирует, для формата это непрозрачные байты).
func sampleSections() []Section {
	return []Section{
		{Name: "vault.dat", Blob: []byte("ciphertext-vault-blob")},
		{Name: "chat.dat", Blob: []byte("ciphertext-chat-blob-longer")},
		{Name: "links.dat", Blob: []byte("ciphertext-links")},
	}
}

func TestBackupRoundTrip(t *testing.T) {
	dek := bytes.Repeat([]byte{0xAB}, dekLen)
	secs := sampleSections()

	blob, err := ExportBackup(dek, secs, []byte("backup-pass"), testParams)
	if err != nil {
		t.Fatal(err)
	}
	if string(blob[:8]) != backupMagic {
		t.Fatalf("magic = %q", blob[:8])
	}

	gotDek, gotSecs, err := ImportBackup(blob, []byte("backup-pass"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotDek, dek) {
		t.Fatal("восстановленный DEK != исходный")
	}
	if len(gotSecs) != len(secs) {
		t.Fatalf("секций = %d, ожидалось %d", len(gotSecs), len(secs))
	}
	for i := range secs {
		if gotSecs[i].Name != secs[i].Name || !bytes.Equal(gotSecs[i].Blob, secs[i].Blob) {
			t.Fatalf("секция %d не совпала: %+v vs %+v", i, gotSecs[i], secs[i])
		}
	}
}

func TestBackupWrongPassword(t *testing.T) {
	dek := bytes.Repeat([]byte{0x01}, dekLen)
	blob, err := ExportBackup(dek, sampleSections(), []byte("right"), testParams)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := ImportBackup(blob, []byte("wrong")); err != ErrDecrypt {
		t.Fatalf("неверный пароль: err = %v, want ErrDecrypt", err)
	}
	// пустой пароль тоже не должен открывать
	if _, _, err := ImportBackup(blob, []byte("")); err != ErrDecrypt {
		t.Fatalf("пустой пароль: err = %v, want ErrDecrypt", err)
	}
}

func TestBackupTamper(t *testing.T) {
	dek := bytes.Repeat([]byte{0x02}, dekLen)
	blob, err := ExportBackup(dek, sampleSections(), []byte("pw"), testParams)
	if err != nil {
		t.Fatal(err)
	}

	// Подмена байта соли (в заголовке → и в AAD, и в производном KEK): аутентификация падает.
	tampSalt := append([]byte(nil), blob...)
	tampSalt[24] ^= 0xFF // salt начинается на offset 22
	if _, _, err := ImportBackup(tampSalt, []byte("pw")); err != ErrDecrypt {
		t.Fatalf("подмена соли: err = %v, want ErrDecrypt", err)
	}

	// Подмена байта тела (ciphertext/тег): аутентификация падает.
	tampBody := append([]byte(nil), blob...)
	tampBody[len(tampBody)-1] ^= 0xFF
	if _, _, err := ImportBackup(tampBody, []byte("pw")); err != ErrDecrypt {
		t.Fatalf("подмена тела: err = %v, want ErrDecrypt", err)
	}

	// Усечение файла.
	if _, _, err := ImportBackup(blob[:len(blob)-5], []byte("pw")); err == nil {
		t.Fatal("усечённый файл принят")
	}
}

func TestBackupBadMagicVersion(t *testing.T) {
	dek := bytes.Repeat([]byte{0x03}, dekLen)
	blob, err := ExportBackup(dek, nil, []byte("pw"), testParams)
	if err != nil {
		t.Fatal(err)
	}

	badMagic := append([]byte(nil), blob...)
	badMagic[0] ^= 0xFF
	if _, _, err := ImportBackup(badMagic, []byte("pw")); err != ErrBackupBadFormat {
		t.Fatalf("битая магия: err = %v, want ErrBackupBadFormat", err)
	}

	badVer := append([]byte(nil), blob...)
	badVer[8] = 0xFE
	if _, _, err := ImportBackup(badVer, []byte("pw")); err != ErrBackupUnsupportedVersion {
		t.Fatalf("битая версия: err = %v, want ErrBackupUnsupportedVersion", err)
	}
}

func TestBackupAbsurdKDFParamsRejected(t *testing.T) {
	dek := bytes.Repeat([]byte{0x06}, dekLen)
	blob, err := ExportBackup(dek, nil, []byte("pw"), testParams)
	if err != nil {
		t.Fatal(err)
	}
	// Memory = 0xFFFFFFFF KiB — без границы deriveKEK попытался бы аллоцировать терабайты.
	// Отвергается на разборе заголовка, ДО Argon2id.
	absurd := append([]byte(nil), blob...)
	absurd[13], absurd[14], absurd[15], absurd[16] = 0xFF, 0xFF, 0xFF, 0xFF // Memory на offset 13
	if _, _, err := ImportBackup(absurd, []byte("pw")); err != ErrBackupBadFormat {
		t.Fatalf("абсурдная память: err = %v, want ErrBackupBadFormat", err)
	}
}

func TestBackupEmptyAndPartialSections(t *testing.T) {
	dek := bytes.Repeat([]byte{0x04}, dekLen)

	// Без секций (например, свежий пустой контур).
	blob, err := ExportBackup(dek, nil, []byte("pw"), testParams)
	if err != nil {
		t.Fatal(err)
	}
	gotDek, secs, err := ImportBackup(blob, []byte("pw"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotDek, dek) || len(secs) != 0 {
		t.Fatalf("пустой: dekEqual=%v nSecs=%d", bytes.Equal(gotDek, dek), len(secs))
	}

	// Только vault (старый контур без chat/links).
	only := []Section{{Name: "vault.dat", Blob: []byte("v")}}
	blob2, err := ExportBackup(dek, only, []byte("pw"), testParams)
	if err != nil {
		t.Fatal(err)
	}
	_, secs2, err := ImportBackup(blob2, []byte("pw"))
	if err != nil {
		t.Fatal(err)
	}
	if len(secs2) != 1 || secs2[0].Name != "vault.dat" {
		t.Fatalf("частичный набор: secs = %+v", secs2)
	}
}

func TestExportRejectsBadInput(t *testing.T) {
	good := bytes.Repeat([]byte{0x07}, dekLen)
	if _, err := ExportBackup(good[:16], sampleSections(), []byte("pw"), testParams); err == nil {
		t.Fatal("короткий DEK принят")
	}
	if _, err := ExportBackup(good, []Section{{Name: "", Blob: []byte("x")}}, []byte("pw"), testParams); err == nil {
		t.Fatal("пустое имя секции принято")
	}
	tooMany := make([]Section, maxSections+1)
	for i := range tooMany {
		tooMany[i] = Section{Name: "x", Blob: nil}
	}
	if _, err := ExportBackup(good, tooMany, []byte("pw"), testParams); err != ErrBackupTooLarge {
		t.Fatalf("перебор секций: err = %v, want ErrBackupTooLarge", err)
	}
}

// TestExportRejectsOutOfRangeKDF — экспорт с параметрами KDF вне поддерживаемых границ должен
// падать сразу (иначе создал бы бэкап, который restore потом отвергнет — нерасшифровываемым).
func TestExportRejectsOutOfRangeKDF(t *testing.T) {
	dek := bytes.Repeat([]byte{0x33}, dekLen)
	bad := testParams
	bad.Memory = maxKDFMemoryKiB + 1
	if _, err := ExportBackup(dek, nil, []byte("pw"), bad); err == nil {
		t.Fatal("export принял Memory сверх лимита")
	}
}

func TestParseInnerMalformed(t *testing.T) {
	// Слишком короткий (нет даже DEK+счётчика).
	if _, _, err := parseInner([]byte{0x00}); err != ErrBackupBadFormat {
		t.Fatalf("короткий: %v", err)
	}
	// DEK + nSecs=1, но секция обрезана (nameLen указывает за конец).
	in := append(bytes.Repeat([]byte{0}, dekLen), 0x01) // nSecs = 1
	in = append(in, 0x09)                               // nameLen = 9, но имени/длины нет
	if _, _, err := parseInner(in); err != ErrBackupBadFormat {
		t.Fatalf("обрезанная секция: %v", err)
	}
	// Хвостовой мусор после корректной секции.
	tail := append(bytes.Repeat([]byte{0}, dekLen), 0x00) // nSecs = 0
	tail = append(tail, 0xDE, 0xAD)                       // лишние байты
	if _, _, err := parseInner(tail); err != ErrBackupBadFormat {
		t.Fatalf("хвостовой мусор: %v", err)
	}
}

// FuzzParseBackup проверяет, что ЧИСТЫЕ парсеры (parseBackupHeader/parseInner) не паникуют ни
// на каком входе и согласованы (mirror FuzzParseKeystore). Намеренно не вызываем ImportBackup:
// он запускает Argon2id (deriveKEK), фаззить дорогую KDF смысла нет — цель в устойчивости
// разбора, а границы параметров и так проверяются здесь как инвариант.
func FuzzParseBackup(f *testing.F) {
	dek := bytes.Repeat([]byte{0x05}, dekLen)
	if blob, err := ExportBackup(dek, sampleSections(), []byte("pw"), testParams); err == nil {
		f.Add(blob)
	}
	f.Add([]byte(backupMagic))
	f.Add([]byte(nil))
	f.Add(make([]byte, backupHeaderLen))

	f.Fuzz(func(t *testing.T, data []byte) {
		if header, salt, p, body, err := parseBackupHeader(data); err == nil {
			if len(header) != backupHeaderLen {
				t.Fatalf("header len = %d != %d", len(header), backupHeaderLen)
			}
			if len(salt) != saltLen {
				t.Fatalf("salt len = %d != %d", len(salt), saltLen)
			}
			if len(body) < chacha20poly1305.NonceSizeX+chacha20poly1305.Overhead {
				t.Fatalf("body слишком короткий: %d", len(body))
			}
			if p.KeyLen != dekLen ||
				p.Time == 0 || p.Time > maxKDFTime ||
				p.Threads == 0 || p.Threads > maxKDFThreads ||
				p.Memory == 0 || p.Memory > maxKDFMemoryKiB {
				t.Fatalf("параметры вне границ прошли валидацию: %+v", p)
			}
		}
		if gotDek, _, err := parseInner(data); err == nil && len(gotDek) != dekLen {
			t.Fatalf("parseInner: dek len = %d != %d", len(gotDek), dekLen)
		}
	})
}
