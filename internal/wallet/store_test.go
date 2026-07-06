package wallet

import (
	"bytes"
	"path/filepath"
	"testing"
)

func testDEK() []byte { return bytes.Repeat([]byte{0x42}, 32) }

// TestCreateOpenRoundTrip — пустое хранилище создаётся, открывается и не содержит кошельков.
func TestCreateOpenRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wallet.dat")
	dek := testDEK()
	if _, err := Create(path, dek); err != nil {
		t.Fatal(err)
	}
	s, err := Open(path, dek)
	if err != nil {
		t.Fatal(err)
	}
	if s.HasBTC() || s.HasXMR() {
		t.Fatal("свежее хранилище не должно содержать кошельков")
	}
	if _, err := s.BTC(); err != ErrNotFound {
		t.Fatalf("BTC(): err=%v, want ErrNotFound", err)
	}
	if _, err := s.XMR(); err != ErrNotFound {
		t.Fatalf("XMR(): err=%v, want ErrNotFound", err)
	}
}

// TestSetBTCPersists — заданный BTC-кошелёк сохраняется, переоткрывается и возвращается копией.
func TestSetBTCPersists(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wallet.dat")
	dek := testDEK()
	s, err := Create(path, dek)
	if err != nil {
		t.Fatal(err)
	}
	want := BTCWallet{Network: "testnet", Mnemonic: "test seed phrase words", AccountXPub: "vpub…", NextReceive: 3}
	if err := s.SetBTC(want); err != nil {
		t.Fatal(err)
	}

	if got, _ := s.BTC(); got != want {
		t.Fatalf("BTC()=%+v, want %+v", got, want)
	}

	// переоткрытие под тем же DEK видит сохранённое
	reopened, err := Open(path, dek)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := reopened.BTC(); b != want {
		t.Fatalf("после переоткрытия BTC=%+v, want %+v", b, want)
	}
}

// TestOpenWrongDEK — чужой DEK не расшифровывает хранилище (fail closed).
func TestOpenWrongDEK(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wallet.dat")
	if _, err := Create(path, testDEK()); err != nil {
		t.Fatal(err)
	}
	other := bytes.Repeat([]byte{0x99}, 32)
	if _, err := Open(path, other); err == nil {
		t.Fatal("Open под чужим DEK должен провалиться")
	}
}

// TestOpenOrCreateMigrates — отсутствующий файл создаётся пустым (миграция старых контуров).
func TestOpenOrCreateMigrates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wallet.dat")
	s, err := OpenOrCreate(path, testDEK())
	if err != nil {
		t.Fatal(err)
	}
	if s.HasBTC() || s.HasXMR() {
		t.Fatal("мигрированное хранилище должно быть пустым")
	}
}
