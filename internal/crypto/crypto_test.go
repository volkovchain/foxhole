package crypto

import (
	"bytes"
	"errors"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"
)

func testKey() []byte {
	k := make([]byte, 32)
	for i := range k {
		k[i] = byte(i * 7)
	}
	return k
}

func TestEncryptDecryptRoundtrip(t *testing.T) {
	key := testKey()
	for _, pt := range [][]byte{
		{},
		[]byte("x"),
		[]byte("привет, мир — Foxhole"),
		bytes.Repeat([]byte{0x5A}, 4096),
	} {
		blob, err := Encrypt(key, pt)
		if err != nil {
			t.Fatalf("Encrypt(len=%d): %v", len(pt), err)
		}
		if len(blob) != chacha20poly1305.NonceSizeX+len(pt)+chacha20poly1305.Overhead {
			t.Fatalf("blob len = %d для pt len=%d", len(blob), len(pt))
		}
		got, err := Decrypt(key, blob)
		if err != nil {
			t.Fatalf("Decrypt(len=%d): %v", len(pt), err)
		}
		if !bytes.Equal(got, pt) {
			t.Fatalf("roundtrip mismatch: got %x want %x", got, pt)
		}
	}
}

func TestDomainEnvelopeRejectsCrossStoreAndSupportsLegacy(t *testing.T) {
	key := testKey()
	blob, err := EncryptDomain(key, "vault-v1", []byte(`{"records":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	plain, legacy, err := DecryptDomain(key, "vault-v1", blob)
	if err != nil || legacy || string(plain) != `{"records":[]}` {
		t.Fatalf("domain roundtrip: legacy=%v plain=%q err=%v", legacy, plain, err)
	}
	if _, _, err := DecryptDomain(key, "chat-v1", blob); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("cross-domain err=%v, want ErrDecrypt", err)
	}

	old, err := Encrypt(key, []byte(`{"records":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	plain, legacy, err = DecryptDomain(key, "vault-v1", old)
	if err != nil || !legacy || string(plain) != `{"records":[]}` {
		t.Fatalf("legacy open: legacy=%v plain=%q err=%v", legacy, plain, err)
	}
}

// TestEncryptRandomNonce: повторное шифрование одного и того же plaintext даёт разные blob
// (случайный nonce), и nonce-префиксы различаются.
func TestEncryptRandomNonce(t *testing.T) {
	key := testKey()
	pt := []byte("одинаковый текст")
	b1, err := Encrypt(key, pt)
	if err != nil {
		t.Fatal(err)
	}
	b2, err := Encrypt(key, pt)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(b1, b2) {
		t.Fatal("два шифрования совпали — nonce не случайный")
	}
	n := chacha20poly1305.NonceSizeX
	if bytes.Equal(b1[:n], b2[:n]) {
		t.Fatal("nonce-префиксы совпали")
	}
}

func TestDecryptErrors(t *testing.T) {
	key := testKey()
	pt := []byte("секрет")
	blob, err := Encrypt(key, pt)
	if err != nil {
		t.Fatal(err)
	}

	// Слишком короткий blob.
	for _, n := range []int{0, 1, chacha20poly1305.NonceSizeX, chacha20poly1305.NonceSizeX + chacha20poly1305.Overhead - 1} {
		if _, err := Decrypt(key, blob[:n]); err != ErrDecrypt {
			t.Fatalf("короткий blob len=%d: err = %v, ожидалось ErrDecrypt", n, err)
		}
	}

	// Неверный ключ.
	wrong := testKey()
	wrong[0] ^= 0xFF
	if _, err := Decrypt(wrong, blob); err != ErrDecrypt {
		t.Fatalf("неверный ключ: err = %v, ожидалось ErrDecrypt", err)
	}

	// Порча в nonce / ciphertext / tag — каждая обязана провалить аутентификацию.
	for _, pos := range []int{0, chacha20poly1305.NonceSizeX, len(blob) - 1} {
		bad := append([]byte(nil), blob...)
		bad[pos] ^= 0x01
		if _, err := Decrypt(key, bad); err != ErrDecrypt {
			t.Fatalf("порча байта %d: err = %v, ожидалось ErrDecrypt", pos, err)
		}
	}

	// Неверная длина ключа → ошибка (не ErrDecrypt, но и не паника).
	if _, err := Decrypt(make([]byte, 16), blob); err == nil {
		t.Fatal("ключ неверной длины: ожидалась ошибка")
	}
}

func TestZero(t *testing.T) {
	b := []byte{1, 2, 3, 4, 5}
	Zero(b)
	for i, v := range b {
		if v != 0 {
			t.Fatalf("байт %d = %d, ожидался 0", i, v)
		}
	}
}
