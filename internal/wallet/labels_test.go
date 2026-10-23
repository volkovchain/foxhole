package wallet

import (
	"os"
	"path/filepath"
	"sync"
	"testing"

	"foxhole/internal/crypto"
	"foxhole/internal/organize"
)

func TestLabelsPersistenceIsolationAndFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wallet.dat")
	s, err := Create(path, testDEK())
	if err != nil {
		t.Fatal(err)
	}
	if s.SetLabels("btc", organize.Labels{}) == nil {
		t.Fatal("несуществующий кошелёк принят")
	}
	original := BTCWallet{Mnemonic: "secret", Network: "testnet", NextChange: 7, NextReceive: 9}
	if err = s.SetBTC(original); err != nil {
		t.Fatal(err)
	}
	if err = s.SetXMR(XMRWallet{WalletFile: "xmr", WalletPass: "secret"}); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"btc", "xmr"} {
		labels := organize.Labels{GroupID: "g", Tags: []string{" Work ", "work", "prod"}}
		if err = s.SetLabels(kind, labels); err != nil {
			t.Fatal(err)
		}
		labels.Tags[0] = "bad"
		got := s.Labels(kind)
		if len(got.Tags) != 2 || got.Tags[0] != "Work" {
			t.Fatal(got)
		}
		got.Tags[0] = "bad"
		if s.Labels(kind).Tags[0] != "Work" {
			t.Fatal("не копируются теги")
		}
	}
	s, err = Open(path, testDEK())
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := s.BTC(); got != original {
		t.Fatal("изменены ключи/индексы")
	}
	if s.Labels("btc").GroupID != "g" || s.Labels("xmr").GroupID != "g" {
		t.Fatal("метки потеряны")
	}
	s.path = filepath.Join(t.TempDir(), "missing", "wallet.dat")
	if s.SetLabels("btc", organize.Labels{GroupID: "changed"}) == nil || s.Labels("btc").GroupID != "g" {
		t.Fatal("нет отката при ошибке записи")
	}
}

func TestLabelsConcurrent(t *testing.T) {
	s, err := Create(filepath.Join(t.TempDir(), "wallet.dat"), testDEK())
	if err != nil {
		t.Fatal(err)
	}
	if err = s.SetBTC(BTCWallet{Network: "testnet"}); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 10 {
				if err := s.SetLabels("btc", organize.Labels{Tags: []string{"tag"}}); err != nil {
					t.Error(err)
				}
				_ = s.Labels("btc")
				_, _ = s.BTC()
			}
		})
	}
	wg.Wait()
}

func TestLabelsSchemaCompatibility(t *testing.T) {
	for _, tc := range []struct {
		plain string
		valid bool
	}{
		{`{"btc":{"network":"testnet","next_receive":5}}`, true},
		{`{"schema_version":3}`, false},
		{`{"schema_version":2,"labels":{"other":{}}}`, false},
		{`{"schema_version":2,"labels":{"btc":{"tags":123}}}`, false},
	} {
		path := filepath.Join(t.TempDir(), "wallet.dat")
		blob, err := crypto.EncryptDomain(testDEK(), "wallet-v1", []byte(tc.plain))
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(path, blob, 0600); err != nil {
			t.Fatal(err)
		}
		s, err := Open(path, testDEK())
		if (err == nil) != tc.valid {
			t.Fatalf("valid=%v err=%v", tc.valid, err)
		}
		if tc.valid && (s.Labels("btc").GroupID != "" || len(s.Labels("btc").Tags) != 0) {
			t.Fatal("legacy получил метки")
		}
	}
}
