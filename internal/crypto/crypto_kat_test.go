package crypto

import (
	"bytes"
	"encoding/hex"
	"testing"

	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/chacha20poly1305"
)

// Known-Answer Tests (KAT) криптопримитивов. Цель — поймать любое изменение поведения
// крипто-стека (обновление golang.org/x/crypto, смена параметров, ошибка в обёртке), которое
// тихо сломало бы совместимость: например, иной вывод Argon2id сделал бы НЕОТКРЫВАЕМЫМИ все
// существующие keystore. Поэтому векторы зафиксированы.

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex: %v", err)
	}
	return b
}

// TestArgon2idKAT фиксирует вывод Argon2id (deriveKEK) для известных входов. Это гарантия
// обратной совместимости: тот же пароль+соль+параметры обязаны всегда давать тот же KEK,
// иначе ранее созданные keystore перестанут разблокироваться.
func TestArgon2idKAT(t *testing.T) {
	salt := make([]byte, 16)
	for i := range salt {
		salt[i] = byte(i)
	}
	params := KDFParams{Time: 3, Memory: 32 * 1024, Threads: 4, KeyLen: 32}
	want := "ee2dfb135998b02926082487668738142ee9525c4864b1178b474976ed30033a"

	got := deriveKEK([]byte("correct horse battery staple"), salt, params)
	if h := hex.EncodeToString(got); h != want {
		t.Fatalf("Argon2id KAT mismatch:\n got  %s\n want %s\n(изменился вывод KDF — это сломает существующие keystore!)", h, want)
	}
	if len(got) != int(params.KeyLen) {
		t.Fatalf("длина ключа = %d, ожидалось %d", len(got), params.KeyLen)
	}
}

// TestXChaCha20Poly1305Construction независимо проверяет, что используемый AEAD действительно
// XChaCha20-Poly1305 по спецификации: NewX(key, nonce24) == ChaCha20-Poly1305(HChaCha20(key,
// nonce24[:16]), 0x00000000||nonce24[16:24]). Это перекрёстная сверка без риска опечаток в
// длинном эталонном векторе.
func TestXChaCha20Poly1305Construction(t *testing.T) {
	key := make([]byte, chacha20poly1305.KeySize)
	for i := range key {
		key[i] = byte(i + 1)
	}
	nonce := make([]byte, chacha20poly1305.NonceSizeX) // 24 байта
	for i := range nonce {
		nonce[i] = byte(0x40 + i)
	}

	for _, pt := range [][]byte{
		nil,
		[]byte("a"),
		[]byte("Ladies and Gentlemen of the class of '99"),
		bytes.Repeat([]byte{0xAB}, 1000),
	} {
		x, err := chacha20poly1305.NewX(key)
		if err != nil {
			t.Fatal(err)
		}
		want := x.Seal(nil, nonce, pt, nil)

		subkey, err := chacha20.HChaCha20(key, nonce[:16])
		if err != nil {
			t.Fatal(err)
		}
		var n12 [chacha20poly1305.NonceSize]byte
		copy(n12[4:], nonce[16:24])
		base, err := chacha20poly1305.New(subkey)
		if err != nil {
			t.Fatal(err)
		}
		got := base.Seal(nil, n12[:], pt, nil)

		if !bytes.Equal(want, got) {
			t.Fatalf("NewX != HChaCha20+ChaCha20Poly1305 для pt len=%d:\n NewX %x\n comp %x", len(pt), want, got)
		}
	}
}

// TestDecryptKAT проверяет, что наш Decrypt открывает заранее зафиксированный blob
// (nonce||ciphertext+tag) в известный открытый текст — фиксирует формат обёртки Encrypt/Decrypt
// (длина nonce, порядок, накладные расходы AEAD).
func TestDecryptKAT(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	wantPT := mustHex(t, "466f78686f6c65204b415420706c61696e7465787420e2809420d184d0bed0bad181d185d0bed0bb")
	blob := mustHex(t, "000102030405060708090a0b0c0d0e0f1011121314151617d8ad7717ffbee88e780572eebb3ec98125334ddd89f6ff6beb3aee32ed1325e38f87676191d9d9df1af0abb22c2a0d85b27315ca75a83a7d")

	got, err := Decrypt(key, blob)
	if err != nil {
		t.Fatalf("Decrypt KAT: %v", err)
	}
	if !bytes.Equal(got, wantPT) {
		t.Fatalf("Decrypt KAT mismatch:\n got  %x\n want %x", got, wantPT)
	}

	// Порча одного байта тега обязана провалить аутентификацию.
	bad := append([]byte(nil), blob...)
	bad[len(bad)-1] ^= 0x01
	if _, err := Decrypt(key, bad); err != ErrDecrypt {
		t.Fatalf("повреждённый blob: err = %v, ожидалось ErrDecrypt", err)
	}
}
