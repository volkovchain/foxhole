package btc

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/wire"
)

func TestOfflineChainDefaultsAndSnapshots(t *testing.T) {
	chain := NewOffline()
	o, ok := chain.(*offlineChain)
	if !ok {
		t.Fatalf("NewOffline вернул %T, want *offlineChain", chain)
	}
	if err := chain.Start(); err != nil {
		t.Fatal(err)
	}
	if err := chain.Stop(); err != nil {
		t.Fatal(err)
	}
	if err := chain.Watch([]string{"a", "a", "b"}); err != nil {
		t.Fatal(err)
	}
	if len(o.watched) != 2 {
		t.Fatalf("Watch не идемпотентен: unique=%d, want 2", len(o.watched))
	}
	if bal, err := chain.Balance(); err != nil || bal != (Balance{}) {
		t.Fatalf("Balance=%+v err=%v, want zero", bal, err)
	}
	if status := chain.Status(); status != (Status{Backend: "offline"}) {
		t.Fatalf("Status=%+v, want offline/unsynced", status)
	}
	if _, err := chain.Broadcast(wire.NewMsgTx(2)); err == nil {
		t.Fatal("несинхронизированный offline backend разрешил broadcast")
	}

	older := Txn{TxID: "old", Time: time.Unix(10, 0)}
	newer := Txn{TxID: "new", Time: time.Unix(20, 0)}
	o.hist = []Txn{older, newer}
	o.utxos = []UTXO{{Value: 10}, {Value: 20}}
	history, err := chain.History()
	if err != nil {
		t.Fatal(err)
	}
	if len(history) != 2 || history[0].TxID != "new" || history[1].TxID != "old" {
		t.Fatalf("History не отсортирована newest-first: %+v", history)
	}
	history[0].TxID = "mutated"
	again, _ := chain.History()
	if again[0].TxID != "new" {
		t.Fatal("History отдала внутренний slice вызывающему")
	}
	utxos, err := chain.ListUTXOs()
	if err != nil {
		t.Fatal(err)
	}
	utxos[0].Value = 999
	againUTXOs, _ := chain.ListUTXOs()
	if againUTXOs[0].Value != 10 {
		t.Fatal("ListUTXOs отдала внутренний slice вызывающему")
	}
}

func TestStubChainBroadcastAndConcurrentReads(t *testing.T) {
	wantBalance := Balance{Confirmed: 42, Unconfirmed: 7}
	chain := NewStubChain(wantBalance, []Txn{{TxID: "tx"}}, []UTXO{{Value: 42}})
	if status := chain.Status(); !status.Synced || status.Backend != "offline" {
		t.Fatalf("stub Status=%+v, want synced offline", status)
	}
	tx := wire.NewMsgTx(2)
	tx.AddTxOut(&wire.TxOut{Value: 1})
	txid, err := chain.Broadcast(tx)
	if err != nil {
		t.Fatal(err)
	}
	if txid != tx.TxHash().String() {
		t.Fatalf("txid=%q, want %q", txid, tx.TxHash())
	}

	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				_ = chain.Watch([]string{"same", "other"})
				_, _ = chain.Balance()
				_, _ = chain.History()
				_, _ = chain.ListUTXOs()
				_ = chain.Status()
			}
		}()
	}
	wg.Wait()
	if got, _ := chain.Balance(); got != wantBalance {
		t.Fatalf("конкурентный Balance=%+v, want %+v", got, wantBalance)
	}
}

func validNeutrinoConfig(t *testing.T) NeutrinoConfig {
	t.Helper()
	return NeutrinoConfig{
		DataDir: filepath.Join(t.TempDir(), "neutrino"), Network: Testnet,
		TorSOCKS: "127.0.0.1:9050", ConnectPeers: []string{"example.onion:18333"},
	}
}

func TestNewNeutrinoRejectsPrivacyUnsafeConfig(t *testing.T) {
	cases := []struct {
		name string
		cfg  NeutrinoConfig
	}{
		{"missing Tor", NeutrinoConfig{Network: Testnet, ConnectPeers: []string{"peer:18333"}}},
		{"missing explicit peers", NeutrinoConfig{Network: Testnet, TorSOCKS: "127.0.0.1:9050"}},
		{"unknown network", NeutrinoConfig{Network: Network("regtest"), TorSOCKS: "127.0.0.1:9050", ConnectPeers: []string{"peer:18333"}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewNeutrino(tc.cfg); err == nil {
				t.Fatal("небезопасная/невалидная конфигурация принята")
			}
		})
	}
}

func TestNeutrinoWatchIsAtomicIdempotentAndNetworkBound(t *testing.T) {
	chain, err := NewNeutrino(validNeutrinoConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	n := chain.(*neutrinoChain)
	_, valid := scriptOf(t, false, 0)
	const mainnet = "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"

	if err := n.Watch([]string{valid, "not-an-address"}); err == nil {
		t.Fatal("список с повреждённым адресом принят")
	}
	if len(n.scripts) != 0 || len(n.pending) != 0 {
		t.Fatalf("неатомарный Watch оставил частичное состояние: scripts=%d pending=%d", len(n.scripts), len(n.pending))
	}
	if err := n.Watch([]string{mainnet}); err == nil {
		t.Fatal("mainnet-адрес принят testnet backend-ом")
	}
	if len(n.scripts) != 0 || len(n.pending) != 0 {
		t.Fatal("ошибка сети адреса изменила watch-state")
	}
	if err := n.Watch([]string{valid, valid}); err != nil {
		t.Fatal(err)
	}
	if err := n.Watch([]string{valid}); err != nil {
		t.Fatal(err)
	}
	if len(n.scripts) != 1 || len(n.pending) != 1 {
		t.Fatalf("Watch не идемпотентен: scripts=%d pending=%d, want 1/1", len(n.scripts), len(n.pending))
	}
}

func TestNeutrinoAccountingAndDefensiveCopies(t *testing.T) {
	chain, err := NewNeutrino(validNeutrinoConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	n := chain.(*neutrinoChain)
	pkScript, addr := scriptOf(t, false, 0)
	if err := n.Watch([]string{addr}); err != nil {
		t.Fatal(err)
	}

	receive := wire.NewMsgTx(2)
	receive.AddTxOut(&wire.TxOut{Value: 50_000, PkScript: pkScript})
	t1 := time.Unix(1000, 0)
	n.onBlockConnected(100, &wire.BlockHeader{Timestamp: t1}, []*btcutil.Tx{btcutil.NewTx(receive)})
	receivedOut := wire.OutPoint{Hash: receive.TxHash(), Index: 0}

	spend := wire.NewMsgTx(2)
	spend.AddTxIn(wire.NewTxIn(&receivedOut, nil, nil))
	spend.AddTxOut(&wire.TxOut{Value: 20_000, PkScript: pkScript})
	t2 := time.Unix(2000, 0)
	n.onBlockConnected(101, &wire.BlockHeader{Timestamp: t2}, []*btcutil.Tx{btcutil.NewTx(spend)})

	bal, err := n.Balance()
	if err != nil || bal.Confirmed != 20_000 {
		t.Fatalf("Balance=%+v err=%v, want 20000 confirmed", bal, err)
	}
	history, err := n.History()
	if err != nil {
		t.Fatal(err)
	}
	if len(history) != 2 {
		t.Fatalf("History len=%d, want 2", len(history))
	}
	if history[0].AmountSat != -30_000 || history[0].Height != 101 || history[0].Confirmations != 1 || !history[0].Time.Equal(t2) {
		t.Fatalf("spend history=%+v", history[0])
	}
	if history[1].AmountSat != 50_000 || history[1].Height != 100 || history[1].Confirmations != 2 || !history[1].Time.Equal(t1) {
		t.Fatalf("receive history=%+v", history[1])
	}
	history[0].AmountSat = 0
	again, _ := n.History()
	if again[0].AmountSat != -30_000 {
		t.Fatal("History отдала внутреннее состояние")
	}
	utxos, err := n.ListUTXOs()
	if err != nil || len(utxos) != 1 || utxos[0].Value != 20_000 {
		t.Fatalf("ListUTXOs=%+v err=%v", utxos, err)
	}
	utxos[0].Value = 0
	againUTXO, _ := n.ListUTXOs()
	if againUTXO[0].Value != 20_000 {
		t.Fatal("ListUTXOs отдала внутреннее состояние")
	}
	if status := n.Status(); status.Backend != "neutrino" || status.Synced || status.Height != 101 {
		t.Fatalf("pre-start Status=%+v", status)
	}
	if _, err := n.Broadcast(wire.NewMsgTx(2)); err == nil {
		t.Fatal("Broadcast до Start принят")
	}
}

func TestNeutrinoStartFilesystemFailureAndStopIdempotence(t *testing.T) {
	cfg := validNeutrinoConfig(t)
	blockingFile := filepath.Join(t.TempDir(), "not-a-directory")
	if err := os.WriteFile(blockingFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.DataDir = filepath.Join(blockingFile, "child")
	chain, err := NewNeutrino(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := chain.Start(); err == nil {
		t.Fatal("Start с некорректным DataDir должен вернуть ошибку")
	}
	if err := chain.Stop(); err != nil {
		t.Fatal(err)
	}
	if err := chain.Stop(); err != nil {
		t.Fatalf("повторный Stop должен быть безопасным: %v", err)
	}
}

func TestNeutrinoConcurrentAccountingReads(t *testing.T) {
	chain, err := NewNeutrino(validNeutrinoConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	n := chain.(*neutrinoChain)
	pkScript, addr := scriptOf(t, false, 0)
	if err := n.Watch([]string{addr}); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				_, _ = n.Balance()
				_, _ = n.ListUTXOs()
				_, _ = n.History()
				_ = n.Status()
			}
		}()
	}
	for i := 0; i < 20; i++ {
		tx := wire.NewMsgTx(2)
		tx.AddTxOut(&wire.TxOut{Value: int64(i + 1), PkScript: pkScript})
		n.onBlockConnected(int32(i+1), &wire.BlockHeader{Timestamp: time.Unix(int64(i), 0)}, []*btcutil.Tx{btcutil.NewTx(tx)})
	}
	wg.Wait()
	bal, _ := n.Balance()
	if bal.Confirmed != 210 {
		t.Fatalf("concurrent balance=%d, want 210", bal.Confirmed)
	}
}
