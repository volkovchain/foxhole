// Package crypto реализует криптоядро Foxhole: AEAD-шифрование данных, файловые
// примитивы (атомарная запись, crypto-erase) и keystore с двухпарольной схемой
// (см. keystore.go и docs/04-crypto-design.md).
//
// Принцип: данные шифруются симметричным DEK; сам DEK существует только в RAM на
// время сессии и в обёрнутом виде внутри keystore. Уничтожение keystore (crypto-erase)
// делает все зашифрованные данными навсегда нечитаемыми, не трогая большие файлы.
package crypto

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/crypto/chacha20poly1305"
)

// ErrDecrypt возвращается, когда AEAD не проходит аутентификацию (неверный ключ или
// повреждённые данные). Намеренно не уточняет причину.
var ErrDecrypt = errors.New("crypto: decryption failed")

const domainEnvelopePrefix = "FHD1:"

// Encrypt шифрует plaintext ключом key (32 байта) через XChaCha20-Poly1305.
// Возвращает nonce(24) || ciphertext+tag(16). Nonce случайный на каждый вызов.
func Encrypt(key, plaintext []byte) ([]byte, error) {
	return EncryptAD(key, plaintext, nil)
}

// EncryptAD — как Encrypt, но дополнительно аутентифицирует associated data ad: ad не
// шифруется и не входит в вывод, но охватывается тегом. При Decrypt вызывающий обязан
// предъявить те же ad, иначе аутентификация провалится. Используется, чтобы связать
// открытый заголовок формата (версия/KDF-параметры/salt) с телом (анти-downgrade,
// tamper-evidence) — см. backup.go.
func EncryptAD(key, plaintext, ad []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	// Seal дописывает ciphertext к nonce — итог самодостаточен для Decrypt.
	return aead.Seal(nonce, nonce, plaintext, ad), nil
}

// Decrypt расшифровывает blob (формат Encrypt) ключом key. При неверном ключе или
// повреждении возвращает ErrDecrypt.
func Decrypt(key, blob []byte) ([]byte, error) {
	return DecryptAD(key, blob, nil)
}

// DecryptAD — как Decrypt, но проверяет тег с учётом associated data ad (должны совпадать
// с переданными в EncryptAD). Неверный ключ, повреждение или несовпадение ad → ErrDecrypt.
func DecryptAD(key, blob, ad []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	if len(blob) < chacha20poly1305.NonceSizeX+chacha20poly1305.Overhead {
		return nil, ErrDecrypt
	}
	nonce := blob[:chacha20poly1305.NonceSizeX]
	ct := blob[chacha20poly1305.NonceSizeX:]
	pt, err := aead.Open(nil, nonce, ct, ad)
	if err != nil {
		return nil, ErrDecrypt
	}
	return pt, nil
}

// EncryptDomain связывает persistent ciphertext с логическим store и версией формата.
// Аутентифицированный открытый заголовок позволяет выбрать формат, но запрещает подмену между
// store, использующими общий DEK контура.
func EncryptDomain(key []byte, domain string, plaintext []byte) ([]byte, error) {
	header := []byte(domainEnvelopePrefix + domain + ":")
	sealed, err := EncryptAD(key, plaintext, header)
	if err != nil {
		return nil, err
	}
	return append(header, sealed...), nil
}

// DecryptDomain открывает domain-bound envelope. legacy=true обозначает формат до FHD1 и позволяет
// мигрировать его после строгой проверки схемы. FHD1-envelope другого domain всегда отклоняется и
// никогда не считается legacy.
func DecryptDomain(key []byte, domain string, blob []byte) (plain []byte, legacy bool, err error) {
	header := []byte(domainEnvelopePrefix + domain + ":")
	if bytes.HasPrefix(blob, []byte(domainEnvelopePrefix)) {
		if !bytes.HasPrefix(blob, header) {
			return nil, false, ErrDecrypt
		}
		plain, err := DecryptAD(key, blob[len(header):], header)
		return plain, false, err
	}
	plain, err = Decrypt(key, blob)
	return plain, true, err
}

// Zero затирает срез нулями. ВНИМАНИЕ: для эфемерных ключей (KEK) это best-effort —
// Go-рантайм может оставить копии при перемещении/GC. Долгоживущие секреты (DEK сессии)
// держатся в mlock'd-памяти на уровне демона/CLI (memguard), а не здесь.
func Zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// WriteFileAtomic пишет data в path атомарно: temp в том же каталоге → fsync → rename →
// fsync каталога. perm применяется к итоговому файлу.
func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".foxhole-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }() // no-op после успешного rename

	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	return syncDir(dir)
}

// SecureDelete уничтожает файл: перезапись случайными байтами → fsync → truncate →
// unlink → fsync каталога. На SSD/CoW физическое стирание не гарантировано (см.
// docs/04-crypto-design.md §6) — поэтому им стирают маленький keystore, а не большие данные.
// Отсутствие файла не считается ошибкой.
func SecureDelete(path string) error {
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var errs []error
	if fi, statErr := f.Stat(); statErr != nil {
		errs = append(errs, fmt.Errorf("secure delete stat: %w", statErr))
	} else if fi.Size() > 0 {
		buf := make([]byte, fi.Size())
		if _, readErr := io.ReadFull(rand.Reader, buf); readErr != nil {
			errs = append(errs, fmt.Errorf("secure delete random: %w", readErr))
		} else if n, writeErr := f.WriteAt(buf, 0); writeErr != nil {
			errs = append(errs, fmt.Errorf("secure delete overwrite: %w", writeErr))
		} else if int64(n) != fi.Size() {
			errs = append(errs, io.ErrShortWrite)
		}
		Zero(buf)
		if syncErr := f.Sync(); syncErr != nil {
			errs = append(errs, fmt.Errorf("secure delete overwrite sync: %w", syncErr))
		}
	}
	if truncateErr := f.Truncate(0); truncateErr != nil {
		errs = append(errs, fmt.Errorf("secure delete truncate: %w", truncateErr))
	}
	if syncErr := f.Sync(); syncErr != nil {
		errs = append(errs, fmt.Errorf("secure delete truncate sync: %w", syncErr))
	}
	if closeErr := f.Close(); closeErr != nil {
		errs = append(errs, fmt.Errorf("secure delete close: %w", closeErr))
	}
	if removeErr := os.Remove(path); removeErr != nil && !os.IsNotExist(removeErr) {
		errs = append(errs, fmt.Errorf("secure delete unlink: %w", removeErr))
	}
	if syncErr := syncDir(filepath.Dir(path)); syncErr != nil {
		errs = append(errs, fmt.Errorf("secure delete directory sync: %w", syncErr))
	}
	return errors.Join(errs...)
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	if err := d.Sync(); err != nil {
		_ = d.Close()
		return err
	}
	return d.Close()
}
