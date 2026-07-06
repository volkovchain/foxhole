package contour

import (
	"os"
	"path/filepath"
	"testing"

	"foxhole/internal/wallet"
)

// TestDuressErasesWallet — критичный инвариант для средств: ключи/сид горячего кошелька под
// duress уничтожаются (crypto-erase), как сейф/чат/ссылки. Иначе принуждение НЕ сожгло бы
// ключи кошелька — прямая потеря контроля над деньгами (docs/02 §5.1). Клон TestDuressErasesLinks.
func TestDuressErasesWallet(t *testing.T) {
	c := newContour(t)
	if err := c.Init([]byte("login"), []byte("duress")); err != nil {
		t.Fatal(err)
	}
	// зададим реальный BTC-кошелёк (сид — под DEK)
	s, _, err := c.Unlock([]byte("login"))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Wallet().SetBTC(wallet.BTCWallet{Network: "testnet", Mnemonic: "real seed do not disclose"}); err != nil {
		t.Fatal(err)
	}
	s.Close()

	// снимок зашифрованного блоба до duress
	walletFile := filepath.Join(c.Dir, "wallet.dat")
	before, err := os.ReadFile(walletFile)
	if err != nil {
		t.Fatal(err)
	}

	// duress: реальный контур уничтожается, кошелёк реинкарнируется из (пустого) decoy
	ds, outcome, err := c.Unlock([]byte("duress"))
	if err != nil || outcome != Duress {
		t.Fatalf("Unlock(duress): outcome=%v err=%v", outcome, err)
	}
	if ds.Wallet().HasBTC() {
		t.Fatal("подменный кошелёк содержит BTC — сид пережил crypto-erase")
	}
	ds.Close()

	// новый wallet.dat не должен совпадать со старым блобом (старый DEK уничтожен)
	after, err := os.ReadFile(walletFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) == string(after) {
		t.Fatal("wallet.dat не перезаписан под duress — ключи кошелька пережили crypto-erase")
	}
	// старый пароль входа больше не открывает реальный кошелёк (реальный контур уничтожен)
	if _, outcome, _ := c.Unlock([]byte("login")); outcome != Wrong {
		t.Fatalf("после duress старый login: outcome=%v, want Wrong", outcome)
	}
}

// TestDuressCleansDecoyWalletArtifact — после duress на диске не остаётся decoy-wallet.dat
// (раскладка неотличима от обычного одиночного контура), а wallet.dat присутствует.
func TestDuressCleansDecoyWalletArtifact(t *testing.T) {
	c := newContour(t)
	if err := c.Init([]byte("login"), []byte("duress")); err != nil {
		t.Fatal(err)
	}
	ds, outcome, err := c.Unlock([]byte("duress"))
	if err != nil || outcome != Duress {
		t.Fatalf("Unlock(duress): outcome=%v err=%v", outcome, err)
	}
	ds.Close()

	if _, err := os.Stat(filepath.Join(c.Dir, "decoy-wallet.dat")); !os.IsNotExist(err) {
		t.Fatalf("decoy-wallet.dat остался после duress: %v", err)
	}
	if _, err := os.Stat(filepath.Join(c.Dir, "wallet.dat")); err != nil {
		t.Fatalf("wallet.dat отсутствует после duress: %v", err)
	}
}

// TestDecoyWalletVisibleUnderDuress — засеянный в decoy кошелёк виден под duress, а реальный
// уничтожен. Курирование decoy-кошелька доступно из обычной сессии (OpenDecoy).
func TestDecoyWalletVisibleUnderDuress(t *testing.T) {
	c := newContour(t)
	if err := c.Init([]byte("login"), []byte("duress")); err != nil {
		t.Fatal(err)
	}
	// реальный кошелёк
	s, _, err := c.Unlock([]byte("login"))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Wallet().SetBTC(wallet.BTCWallet{Network: "mainnet", Mnemonic: "real"}); err != nil {
		t.Fatal(err)
	}
	// засеваем decoy-кошелёк из обычной сессии
	dv, err := s.OpenDecoy()
	if err != nil {
		t.Fatal(err)
	}
	if err := dv.Wallet().SetBTC(wallet.BTCWallet{Network: "testnet", Mnemonic: "decoy"}); err != nil {
		t.Fatal(err)
	}
	dv.Close()
	s.Close()

	// duress вскрывает decoy
	ds, outcome, err := c.Unlock([]byte("duress"))
	if err != nil || outcome != Duress {
		t.Fatalf("Unlock(duress): outcome=%v err=%v", outcome, err)
	}
	defer ds.Close()
	b, err := ds.Wallet().BTC()
	if err != nil {
		t.Fatalf("под duress ожидался засеянный decoy-кошелёк: %v", err)
	}
	if b.Network != "testnet" || b.Mnemonic == "real" {
		t.Fatalf("под duress виден реальный кошелёк, а не decoy: %+v", b)
	}
}
