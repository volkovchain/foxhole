package wallet

import (
	"errors"
	"path/filepath"
	"testing"

	"foxhole/internal/wallet/btc"
	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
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

func TestBTCOperationsWithoutWalletFailClosed(t *testing.T) {
	s := newStore(t)
	if net, ok := s.BTCNetwork(); ok || net != "" {
		t.Fatalf("BTCNetwork без кошелька = %q/%v, want empty/false", net, ok)
	}
	if _, err := s.CurrentReceiveAddress(); !errors.Is(err, ErrNotFound) {
		t.Fatalf("CurrentReceiveAddress: err=%v, want ErrNotFound", err)
	}
	if _, err := s.NewReceiveAddress(); !errors.Is(err, ErrNotFound) {
		t.Fatalf("NewReceiveAddress: err=%v, want ErrNotFound", err)
	}
	if err := s.AdvanceChange(); !errors.Is(err, ErrNotFound) {
		t.Fatalf("AdvanceChange: err=%v, want ErrNotFound", err)
	}
	if _, err := s.BTCWatchList(); !errors.Is(err, ErrNotFound) {
		t.Fatalf("BTCWatchList: err=%v, want ErrNotFound", err)
	}
}

func TestInitBTCRejectsInvalidInputsWithoutMutation(t *testing.T) {
	s := newStore(t)
	if err := s.InitBTC("not a mnemonic", btc.Testnet); !errors.Is(err, btc.ErrInvalidMnemonic) {
		t.Fatalf("невалидная мнемоника: err=%v, want ErrInvalidMnemonic", err)
	}
	if s.HasBTC() {
		t.Fatal("невалидная мнемоника создала BTC-кошелёк")
	}
	if err := s.InitBTC(testMnemonic, btc.Network("regtest")); err == nil {
		t.Fatal("неизвестная сеть принята")
	}
	if s.HasBTC() {
		t.Fatal("неизвестная сеть создала BTC-кошелёк")
	}
}

func TestAddressCountersRollBackOnFailure(t *testing.T) {
	s := newStore(t)
	bad := BTCWallet{Network: "testnet", AccountXPub: "corrupt-xpub", NextReceive: 41, NextChange: 17}
	if err := s.SetBTC(bad); err != nil {
		t.Fatal(err)
	}
	if _, err := s.NewReceiveAddress(); err == nil {
		t.Fatal("NewReceiveAddress с повреждённым xpub должен вернуть ошибку")
	}
	if got, _ := s.BTC(); got.NextReceive != bad.NextReceive {
		t.Fatalf("NextReceive после ошибки = %d, want rollback to %d", got.NextReceive, bad.NextReceive)
	}
	if _, err := s.BTCWatchList(); err == nil {
		t.Fatal("BTCWatchList с повреждённым xpub должен вернуть ошибку")
	}

	// Ошибка atomic write также не должна оставлять в RAM индекс, которого нет на диске.
	valid := newStore(t)
	if err := valid.InitBTC(testMnemonic, btc.Testnet); err != nil {
		t.Fatal(err)
	}
	valid.path = filepath.Join(t.TempDir(), "missing", "wallet.dat")
	if _, err := valid.NewReceiveAddress(); err == nil {
		t.Fatal("NewReceiveAddress должен вернуть ошибку сохранения")
	}
	if got, _ := valid.BTC(); got.NextReceive != 0 {
		t.Fatalf("NextReceive после ошибки save = %d, want rollback to 0", got.NextReceive)
	}
	if err := valid.AdvanceChange(); err == nil {
		t.Fatal("AdvanceChange должен вернуть ошибку сохранения")
	}
	if got, _ := valid.BTC(); got.NextChange != 0 {
		t.Fatalf("NextChange после ошибки save = %d, want rollback to 0", got.NextChange)
	}
}

func TestReceiveIndexNeverWrapsAndReusesAddress(t *testing.T) {
	s := newStore(t)
	xpub, err := btc.AccountXPub(testMnemonic, btc.Testnet)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetBTC(BTCWallet{
		Network: "testnet", AccountXPub: xpub,
		NextReceive: ^uint32(0), NextChange: ^uint32(0),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.NewReceiveAddress(); err == nil {
		t.Fatal("переполнение NextReceive принято и могло повторно выдать address/0")
	}
	if got, _ := s.BTC(); got.NextReceive != ^uint32(0) {
		t.Fatalf("NextReceive переполнился: got %d", got.NextReceive)
	}
	if err := s.AdvanceChange(); err == nil {
		t.Fatal("переполнение NextChange принято")
	}
	if got, _ := s.BTC(); got.NextChange != ^uint32(0) {
		t.Fatalf("NextChange переполнился: got %d", got.NextChange)
	}
	if _, err := s.BTCWatchList(); err == nil {
		t.Fatal("переполненное окно watch-list принято")
	}
}

type recordingChain struct {
	watchErr, startErr, stopErr, listErr, broadcastErr error
	watched                                            [][]string
	started, stopped                                   int
	bal                                                btc.Balance
	hist                                               []btc.Txn
	utxos                                              []btc.UTXO
	broadcasts                                         []*wire.MsgTx
}

func (c *recordingChain) Start() error { c.started++; return c.startErr }
func (c *recordingChain) Stop() error  { c.stopped++; return c.stopErr }
func (c *recordingChain) Watch(addrs []string) error {
	c.watched = append(c.watched, append([]string(nil), addrs...))
	return c.watchErr
}
func (c *recordingChain) Balance() (btc.Balance, error) { return c.bal, nil }
func (c *recordingChain) History() ([]btc.Txn, error)   { return c.hist, nil }
func (c *recordingChain) ListUTXOs() ([]btc.UTXO, error) {
	return c.utxos, c.listErr
}
func (c *recordingChain) Broadcast(tx *wire.MsgTx) (string, error) {
	c.broadcasts = append(c.broadcasts, tx)
	if c.broadcastErr != nil {
		return "", c.broadcastErr
	}
	return tx.TxHash().String(), nil
}
func (c *recordingChain) Status() btc.Status { return btc.Status{Backend: "recording", Synced: true} }

func spendableUTXO(t *testing.T, value int64) btc.UTXO {
	t.Helper()
	xpub, err := btc.AccountXPub(testMnemonic, btc.Testnet)
	if err != nil {
		t.Fatal(err)
	}
	addr, err := btc.Address(xpub, btc.Testnet, false, 0)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := btcutil.DecodeAddress(addr, &chaincfg.TestNet3Params)
	if err != nil {
		t.Fatal(err)
	}
	script, err := txscript.PayToAddrScript(decoded)
	if err != nil {
		t.Fatal(err)
	}
	var hash chainhash.Hash
	hash[0] = 1
	return btc.UTXO{OutPoint: wire.OutPoint{Hash: hash}, Value: value, PkScript: script, Address: addr}
}

func sendRecipient(t *testing.T) string {
	t.Helper()
	xpub, err := btc.AccountXPub(testMnemonic, btc.Testnet)
	if err != nil {
		t.Fatal(err)
	}
	addr, err := btc.Address(xpub, btc.Testnet, false, 10)
	if err != nil {
		t.Fatal(err)
	}
	return addr
}

func TestBTCServicePropagatesChainErrors(t *testing.T) {
	s := newStore(t)
	if err := s.InitBTC(testMnemonic, btc.Testnet); err != nil {
		t.Fatal(err)
	}

	t.Run("initial watch", func(t *testing.T) {
		wantErr := errors.New("watch failed")
		chain := &recordingChain{watchErr: wantErr}
		svc := NewBTCService(s, chain)
		if err := svc.Start(); !errors.Is(err, wantErr) {
			t.Fatalf("Start err=%v, want %v", err, wantErr)
		}
		if chain.started != 0 {
			t.Fatal("chain.Start вызван после неуспешного Watch")
		}
	})

	t.Run("start", func(t *testing.T) {
		wantErr := errors.New("start failed")
		chain := &recordingChain{startErr: wantErr}
		if err := NewBTCService(s, chain).Start(); !errors.Is(err, wantErr) {
			t.Fatalf("Start err=%v, want %v", err, wantErr)
		}
	})

	t.Run("list UTXO", func(t *testing.T) {
		wantErr := errors.New("list failed")
		chain := &recordingChain{listErr: wantErr}
		if _, err := NewBTCService(s, chain).PrepareSend(sendRecipient(t), 50_000, 1000); !errors.Is(err, wantErr) {
			t.Fatalf("PrepareSend err=%v, want %v", err, wantErr)
		}
	})

	t.Run("new address watch", func(t *testing.T) {
		wantErr := errors.New("watch failed")
		chain := &recordingChain{watchErr: wantErr}
		if _, err := NewBTCService(s, chain).NewReceiveAddress(); !errors.Is(err, wantErr) {
			t.Fatalf("NewReceiveAddress err=%v, want %v", err, wantErr)
		}
	})
}

func TestBTCServiceSendReservesChangeBeforeBroadcast(t *testing.T) {
	newService := func(t *testing.T, broadcastErr error) (*Store, *recordingChain, *BTCService) {
		t.Helper()
		s := newStore(t)
		if err := s.InitBTC(testMnemonic, btc.Testnet); err != nil {
			t.Fatal(err)
		}
		chain := &recordingChain{utxos: []btc.UTXO{spendableUTXO(t, 200_000)}, broadcastErr: broadcastErr}
		return s, chain, NewBTCService(s, chain)
	}

	t.Run("broadcast failure", func(t *testing.T) {
		wantErr := errors.New("broadcast failed")
		s, chain, svc := newService(t, wantErr)
		if _, err := svc.Send(sendRecipient(t), 100_000, 1000); !errors.Is(err, wantErr) {
			t.Fatalf("Send err=%v, want %v", err, wantErr)
		}
		state, _ := s.BTC()
		if state.NextChange != 1 {
			t.Fatalf("change-index не зарезервирован до отказа broadcast: %d", state.NextChange)
		}
		if len(chain.broadcasts) != 1 {
			t.Fatalf("broadcast calls=%d, want 1", len(chain.broadcasts))
		}
	})

	t.Run("persistence failure prevents broadcast", func(t *testing.T) {
		s, chain, svc := newService(t, nil)
		s.path = filepath.Join(t.TempDir(), "missing", "wallet.dat")
		if _, err := svc.Send(sendRecipient(t), 100_000, 1000); err == nil {
			t.Fatal("Send должен вернуть ошибку durable reserve")
		}
		if len(chain.broadcasts) != 0 {
			t.Fatalf("broadcast calls=%d, want 0", len(chain.broadcasts))
		}
	})

	t.Run("success", func(t *testing.T) {
		s, chain, svc := newService(t, nil)
		built, err := svc.Send(sendRecipient(t), 100_000, 1000)
		if err != nil {
			t.Fatal(err)
		}
		if built.TxID == "" || built.ChangeSat <= 0 {
			t.Fatalf("неполный результат отправки: %+v", built)
		}
		state, _ := s.BTC()
		if state.NextChange != 1 {
			t.Fatalf("NextChange=%d, want 1", state.NextChange)
		}
		if len(chain.broadcasts) != 1 {
			t.Fatalf("broadcast calls=%d, want 1", len(chain.broadcasts))
		}
		if got, _ := svc.History(); got != nil {
			t.Fatalf("History=%v, want nil", got)
		}
		if err := svc.Stop(); err != nil || chain.stopped != 1 {
			t.Fatalf("Stop err=%v calls=%d", err, chain.stopped)
		}
	})
}
