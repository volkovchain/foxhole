package wallet

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"foxhole/internal/crypto"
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

func TestSetXMRPersistsAndReturnsCopy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wallet.dat")
	s, err := Create(path, testDEK())
	if err != nil {
		t.Fatal(err)
	}
	want := XMRWallet{Network: "stagenet", WalletFile: "cold-ish", WalletPass: "secret"}
	if err := s.SetXMR(want); err != nil {
		t.Fatal(err)
	}

	got, err := s.XMR()
	if err != nil {
		t.Fatal(err)
	}
	got.WalletPass = "mutated copy"
	again, _ := s.XMR()
	if again != want {
		t.Fatalf("XMR вернул ссылку на внутреннее состояние: got %+v, want %+v", again, want)
	}
	reopened, err := Open(path, testDEK())
	if err != nil {
		t.Fatal(err)
	}
	if persisted, _ := reopened.XMR(); persisted != want {
		t.Fatalf("после переоткрытия XMR=%+v, want %+v", persisted, want)
	}
}

func TestWalletFilePermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wallet.dat")
	if _, err := Create(path, testDEK()); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("права wallet.dat = %04o, want 0600", got)
	}
}

func TestOpenRejectsTamperingAndMalformedPlaintext(t *testing.T) {
	t.Run("ciphertext bit flip", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "wallet.dat")
		if _, err := Create(path, testDEK()); err != nil {
			t.Fatal(err)
		}
		blob, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		blob[len(blob)-1] ^= 0x80
		if err := os.WriteFile(path, blob, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(path, testDEK()); err == nil {
			t.Fatal("повреждённый ciphertext принят")
		}
	})

	t.Run("authenticated invalid JSON", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "wallet.dat")
		blob, err := crypto.Encrypt(testDEK(), []byte(`{"btc":`))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, blob, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(path, testDEK()); err == nil {
			t.Fatal("аутентифицированный, но невалидный JSON принят")
		}
	})

	t.Run("truncated ciphertext", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "wallet.dat")
		if err := os.WriteFile(path, []byte{1, 2, 3}, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(path, testDEK()); err == nil {
			t.Fatal("обрезанный wallet.dat принят")
		}
	})
}

func TestOpenOrCreateDoesNotReplaceCorruptFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wallet.dat")
	want := []byte("not ciphertext")
	if err := os.WriteFile(path, want, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenOrCreate(path, testDEK()); err == nil {
		t.Fatal("повреждённый существующий файл ошибочно заменён пустым")
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("повреждённый файл был изменён: got %q, want %q", got, want)
	}
}

func TestMutationsRollBackWhenSaveFails(t *testing.T) {
	s := newStore(t)
	originalBTC := BTCWallet{Network: "testnet", AccountXPub: "old", NextReceive: 7}
	originalXMR := XMRWallet{Network: "stagenet", WalletFile: "old"}
	if err := s.SetBTC(originalBTC); err != nil {
		t.Fatal(err)
	}
	if err := s.SetXMR(originalXMR); err != nil {
		t.Fatal(err)
	}
	s.path = filepath.Join(t.TempDir(), "missing", "wallet.dat")

	if err := s.SetBTC(BTCWallet{Network: "mainnet"}); err == nil {
		t.Fatal("SetBTC должен вернуть ошибку записи")
	}
	if got, _ := s.BTC(); got != originalBTC {
		t.Fatalf("SetBTC оставил несохранённое состояние в RAM: got %+v, want %+v", got, originalBTC)
	}
	if err := s.SetXMR(XMRWallet{Network: "mainnet"}); err == nil {
		t.Fatal("SetXMR должен вернуть ошибку записи")
	}
	if got, _ := s.XMR(); got != originalXMR {
		t.Fatalf("SetXMR оставил несохранённое состояние в RAM: got %+v, want %+v", got, originalXMR)
	}
}

func TestStoreConcurrentAccess(t *testing.T) {
	s := newStore(t)
	if err := s.SetBTC(BTCWallet{Network: "testnet"}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetXMR(XMRWallet{Network: "stagenet", WalletFile: "wallet"}); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				if i%2 == 0 {
					_ = s.SetBTC(BTCWallet{Network: "testnet", NextReceive: uint32(i*20 + j)})
				} else {
					_ = s.SetXMR(XMRWallet{Network: "stagenet", WalletFile: "wallet"})
				}
				_, _ = s.BTC()
				_, _ = s.XMR()
				_ = s.HasBTC()
				_ = s.HasXMR()
			}
		}(i)
	}
	wg.Wait()
	if _, err := Open(s.path, testDEK()); err != nil {
		t.Fatalf("конкурентные сохранения повредили wallet.dat: %v", err)
	}
}

func TestCreateAndOpenFilesystemErrors(t *testing.T) {
	notDir := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(notDir, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(notDir, "wallet.dat")
	if _, err := Create(path, testDEK()); err == nil {
		t.Fatal("Create в несуществующем каталоге должен завершиться ошибкой")
	}
	if _, err := Open(path, testDEK()); err == nil {
		t.Fatal("Open через обычный файл как каталог должен завершиться ошибкой")
	}
	if _, err := OpenOrCreate(path, testDEK()); err == nil || errors.Is(err, os.ErrNotExist) {
		t.Fatalf("OpenOrCreate скрыл не-ENOENT ошибку: %v", err)
	}
}
