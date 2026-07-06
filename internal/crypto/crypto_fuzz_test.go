package crypto

import (
	"os"
	"path/filepath"
	"testing"
)

// FuzzParseKeystore проверяет, что парсер keystore не паникует ни на каком входе и
// согласован: успешный разбор возможен только для данных ровно нужной длины.
func FuzzParseKeystore(f *testing.F) {
	// Валидный keystore как seed.
	path := filepath.Join(f.TempDir(), "ks.bin")
	if _, _, err := Create(path, []byte("login"), []byte("duress"), testParams); err != nil {
		f.Fatal(err)
	}
	valid, err := os.ReadFile(path)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(valid)
	// v2-keystore (decoy) — валидный вход другого формата, тоже не должен ронять парсер.
	pathD := filepath.Join(f.TempDir(), "ksd.bin")
	if _, _, _, err := CreateWithDecoy(pathD, []byte("login"), []byte("duress"), testParams); err != nil {
		f.Fatal(err)
	}
	if validD, err := os.ReadFile(pathD); err == nil {
		f.Add(validD)
	}
	f.Add([]byte(nil))
	f.Add([]byte(magic))
	f.Add(make([]byte, fileLen))   // нули правильной длины
	f.Add(make([]byte, fileLen-1)) // на байт короче
	f.Add(append([]byte(magic), make([]byte, fileLen-len(magic))...))

	f.Fuzz(func(t *testing.T, data []byte) {
		ks, err := parseKeystore("x", data)
		if err == nil {
			if len(data) != fileLen {
				t.Fatalf("разбор успешен, но длина %d != %d", len(data), fileLen)
			}
			if ks == nil {
				t.Fatal("nil keystore без ошибки")
			}
			if len(ks.salt) != saltLen || len(ks.slotA) != slotLen || len(ks.slotB) != slotLen {
				t.Fatalf("несогласованные длины полей: salt=%d slotA=%d slotB=%d",
					len(ks.salt), len(ks.slotA), len(ks.slotB))
			}
		}
	})
}

// FuzzDecrypt проверяет, что Decrypt не паникует на произвольных ключе и blob (любой длины,
// в т.ч. неверной длины ключа) — только возвращает данные или ошибку.
func FuzzDecrypt(f *testing.F) {
	key := testKey()
	blob, err := Encrypt(key, []byte("seed plaintext"))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(key, blob)
	f.Add(make([]byte, 32), []byte(nil))
	f.Add([]byte(nil), []byte(nil))
	f.Add(key, blob[:10])

	f.Fuzz(func(t *testing.T, key, blob []byte) {
		_, _ = Decrypt(key, blob) // не должно паниковать ни на каком входе
	})
}
