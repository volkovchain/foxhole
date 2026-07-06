package wallet

import (
	"path/filepath"
	"testing"

	"foxhole/internal/wallet/btc"
)

const testMnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

func newStore(t *testing.T) *Store {
	t.Helper()
	s, err := Create(filepath.Join(t.TempDir(), "wallet.dat"), testDEK())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// TestInitBTCAndAddresses — InitBTC деривирует xpub; адреса приёма совпадают с BIP84-вектором
// (testnet), а «новый адрес» продвигает индекс и не повторяется.
func TestInitBTCAndAddresses(t *testing.T) {
	s := newStore(t)
	if err := s.InitBTC(testMnemonic, btc.Testnet); err != nil {
		t.Fatal(err)
	}
	if !s.HasBTC() {
		t.Fatal("после InitBTC ожидался BTC-кошелёк")
	}

	cur, err := s.CurrentReceiveAddress()
	if err != nil {
		t.Fatal(err)
	}
	const wantFirst = "tb1q6rz28mcfaxtmd6v789l9rrlrusdprr9pqcpvkl" // testnet m/84'/1'/0'/0/0
	if cur != wantFirst {
		t.Fatalf("текущий адрес приёма = %s, want %s", cur, wantFirst)
	}

	next, err := s.NewReceiveAddress()
	if err != nil {
		t.Fatal(err)
	}
	if next == cur {
		t.Fatal("новый адрес совпал с текущим — индекс не продвинулся")
	}

	// продвижение персистится
	reopened, err := Open(s.path, testDEK())
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := reopened.CurrentReceiveAddress(); got != next {
		t.Fatalf("после переоткрытия текущий адрес = %s, want %s", got, next)
	}
}

// TestBTCWatchList — окно наблюдения включает приём и change в пределах gap-лимита.
func TestBTCWatchList(t *testing.T) {
	s := newStore(t)
	if err := s.InitBTC(testMnemonic, btc.Testnet); err != nil {
		t.Fatal(err)
	}
	list, err := s.BTCWatchList()
	if err != nil {
		t.Fatal(err)
	}
	// NextReceive=0, NextChange=0 → по gap адресов каждой ветви.
	if want := 2 * btcGapLimit; len(list) != want {
		t.Fatalf("watch-list = %d адресов, want %d", len(list), want)
	}
	// все адреса уникальны
	seen := map[string]bool{}
	for _, a := range list {
		if seen[a] {
			t.Fatalf("дубликат адреса в watch-list: %s", a)
		}
		seen[a] = true
	}
}

// TestBTCServiceOffline — сервис с офлайн-бэкендом: адреса приёма работают, баланс = 0, не синхронизирован.
func TestBTCServiceOffline(t *testing.T) {
	s := newStore(t)
	if err := s.InitBTC(testMnemonic, btc.Testnet); err != nil {
		t.Fatal(err)
	}
	svc := NewBTCService(s, btc.NewOffline())
	if err := svc.Start(); err != nil {
		t.Fatal(err)
	}
	defer svc.Stop()

	if _, err := svc.CurrentReceiveAddress(); err != nil {
		t.Fatal(err)
	}
	bal, err := svc.Balance()
	if err != nil {
		t.Fatal(err)
	}
	if bal.Confirmed != 0 {
		t.Fatalf("офлайн-баланс = %d, want 0", bal.Confirmed)
	}
	if svc.Status().Synced {
		t.Fatal("офлайн-бэкенд не должен считаться синхронизированным")
	}
}
