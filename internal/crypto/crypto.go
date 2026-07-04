// Package crypto реализует криптоядро Foxhole: AEAD-шифрование данных, файловые
// примитивы (атомарная запись, crypto-erase) и keystore с двухпарольной схемой
// (см. keystore.go и docs/04-crypto-design.md).
//
// Принцип: данные шифруются симметричным DEK; сам DEK существует только в RAM на
// время сессии и в обёрнутом виде внутри keystore. Уничтожение keystore (crypto-erase)
// делает все зашифрованные данными навсегда нечитаемыми, не трогая большие файлы.
package crypto

import (
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/crypto/chacha20poly1305"
)

// ErrDecrypt возвращается, когда AEAD не проходит аутентификацию (неверный ключ или
// повреждённые данные). Намеренно не уточняет причину.
var ErrDecrypt = errors.New("crypto: decryption failed")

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
	defer os.Remove(tmpName) // no-op после успешного rename

	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	syncDir(dir)
	return nil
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
	if fi, err := f.Stat(); err == nil && fi.Size() > 0 {
		buf := make([]byte, fi.Size())
		if _, err := rand.Read(buf); err == nil {
			f.WriteAt(buf, 0)
			f.Sync()
		}
		Zero(buf)
	}
	f.Truncate(0)
	f.Sync()
	f.Close()
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	syncDir(filepath.Dir(path))
	return nil
}

func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		d.Sync()
		d.Close()
	}
}
