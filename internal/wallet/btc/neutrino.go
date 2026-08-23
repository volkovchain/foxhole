package btc

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/rpcclient"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
	"github.com/btcsuite/btcwallet/walletdb"
	_ "github.com/btcsuite/btcwallet/walletdb/bdb" // регистрирует bbolt-драйвер walletdb
	"github.com/lightninglabs/neutrino"
	"github.com/lightninglabs/neutrino/headerfs"
	"golang.org/x/net/proxy"
)

// ⚠️ EXPERIMENTAL. Бэкенд neutrino (BIP157/158) поверх Tor. Подключение/остановка и статус
// синхронизации инспектируемо-корректны; учёт баланса/истории через rescan НЕ верифицирован
// вживую в текущей среде (нужен testnet + достижимые пиры через Tor). По правилу проекта
// (не выдавать непроверенный сетевой код за рабочий; см. docs/05 M0/M5, CONTINUE-omemo) бэкенд:
//   - ВЫКЛючен по умолчанию (дефолт — offlineChain, где адреса приёма работают),
//   - включается явным opt-in (флаг демона),
//   - помечен EXPERIMENTAL в UI; доверять балансу можно только после живой проверки на testnet.
//
// Приватность (инвариант): весь внешний обмен идёт ТОЛЬКО через Tor SOCKS5 (Dialer), локальный
// DNS запрещён (NameResolver отказывает) — иначе утекли бы адреса/намерения. Пиры задаются явно
// (ConnectPeers), т.к. без DNS автосидинг недоступен.

// NeutrinoConfig — параметры EXPERIMENTAL-бэкенда neutrino.
type NeutrinoConfig struct {
	DataDir      string   // каталог для заголовков/фильтров (на LUKS-томе)
	Network      Network  // testnet | mainnet
	TorSOCKS     string   // адрес Tor SOCKS5 (напр. 127.0.0.1:9050) — обязателен
	ConnectPeers []string // явные пиры (host:port, желательно .onion) — обязателен (DNS запрещён)
	BirthHeight  int32    // высота начала сканирования (0 = с генезиса; медленно, но безопасно)
}

type neutrinoChain struct {
	cfg      NeutrinoConfig
	params   *chaincfg.Params
	cs       *neutrino.ChainService
	db       walletdb.DB
	rescan   *neutrino.Rescan
	quit     chan struct{}
	started  bool
	stopOnce sync.Once
	stopErr  error

	mu         sync.Mutex
	scripts    map[string]struct{}    // hex(pkScript) отслеживаемых адресов
	pending    []btcutil.Address      // адреса, добавленные до Start
	utxos      map[wire.OutPoint]UTXO // непотраченные выходы кошелька
	hist       []Txn                  // история (нетто-эффект по блокам)
	bestHeight int32
}

// NewNeutrino создаёт EXPERIMENTAL-бэкенд neutrino поверх Tor. Ошибка, если Tor/пиры не заданы
// (без них либо не работает, либо потёк бы clearnet).
func NewNeutrino(cfg NeutrinoConfig) (Chain, error) {
	if cfg.TorSOCKS == "" {
		return nil, errors.New("btc/neutrino: требуется адрес Tor SOCKS5 (clearnet запрещён)")
	}
	if len(cfg.ConnectPeers) == 0 {
		return nil, errors.New("btc/neutrino: требуются явные пиры (DNS-сидинг отключён ради приватности)")
	}
	params, err := cfg.Network.params()
	if err != nil {
		return nil, err
	}
	return &neutrinoChain{
		cfg:     cfg,
		params:  params,
		quit:    make(chan struct{}),
		scripts: map[string]struct{}{},
		utxos:   map[wire.OutPoint]UTXO{},
	}, nil
}

// torDialer маршрутизирует исходящие TCP через Tor SOCKS5 (resolve — на стороне прокси, .onion ок).
func torDialer(socks string) (func(net.Addr) (net.Conn, error), error) {
	pd, err := proxy.SOCKS5("tcp", socks, nil, proxy.Direct)
	if err != nil {
		return nil, err
	}
	return func(addr net.Addr) (net.Conn, error) { return pd.Dial("tcp", addr.String()) }, nil
}

func (n *neutrinoChain) Start() error {
	dialer, err := torDialer(n.cfg.TorSOCKS)
	if err != nil {
		return err
	}
	// Данные neutrino (заголовки/фильтры) — публичные данные цепи, НЕ под DEK; каталог на
	// LUKS-томе создаётся деплоем, но подстрахуемся.
	if err := os.MkdirAll(n.cfg.DataDir, 0o700); err != nil {
		return err
	}
	db, err := walletdb.Create("bdb", filepath.Join(n.cfg.DataDir, "neutrino.db"), true, 60*time.Second)
	if err != nil {
		return err
	}
	n.db = db
	cs, err := neutrino.NewChainService(neutrino.Config{
		DataDir:      n.cfg.DataDir,
		Database:     db,
		ChainParams:  *n.params,
		ConnectPeers: n.cfg.ConnectPeers,
		Dialer:       dialer,
		// Локальный DNS запрещён: любой резолвинг = утечка. Пиры заданы явно; .onion резолвит Tor.
		NameResolver: func(string) ([]net.IP, error) {
			return nil, errors.New("btc/neutrino: локальный DNS запрещён (только Tor)")
		},
	})
	if err != nil {
		_ = db.Close()
		return err
	}
	n.cs = cs
	if err := cs.Start(); err != nil {
		_ = db.Close()
		return err
	}

	n.mu.Lock()
	watch := n.pending
	n.pending = nil
	n.mu.Unlock()

	r := neutrino.NewRescan(
		&neutrino.RescanChainSource{ChainService: cs},
		neutrino.StartBlock(&headerfs.BlockStamp{Height: n.cfg.BirthHeight}),
		neutrino.QuitChan(n.quit),
		neutrino.WatchAddrs(watch...),
		neutrino.NotificationHandlers(rpcclient.NotificationHandlers{
			OnFilteredBlockConnected: n.onBlockConnected,
		}),
	)
	n.rescan = r
	_ = r.Start() // ошибки rescan приходят в канал; для EXPERIMENTAL-MVP не блокируемся на них
	n.started = true
	return nil
}

func (n *neutrinoChain) Stop() error {
	n.stopOnce.Do(func() {
		close(n.quit)
		if n.cs != nil {
			n.stopErr = n.cs.Stop()
		}
		if n.db != nil {
			_ = n.db.Close()
		}
	})
	return n.stopErr
}

// Watch регистрирует адреса. До Start — накапливает; после — обновляет активный rescan.
func (n *neutrinoChain) Watch(addrs []string) error {
	type candidate struct {
		address btcutil.Address
		script  string
	}
	candidates := make([]candidate, 0, len(addrs))
	for _, a := range addrs {
		ad, err := btcutil.DecodeAddress(a, n.params)
		if err != nil {
			return fmt.Errorf("btc/neutrino: адрес %q: %w", a, err)
		}
		if !ad.IsForNet(n.params) {
			return fmt.Errorf("btc/neutrino: адрес %q не для сети %s", a, n.cfg.Network)
		}
		script, err := txscript.PayToAddrScript(ad)
		if err != nil {
			return err
		}
		candidates = append(candidates, candidate{address: ad, script: hex.EncodeToString(script)})
	}

	n.mu.Lock()
	decoded := make([]btcutil.Address, 0, len(candidates))
	for _, c := range candidates {
		if _, exists := n.scripts[c.script]; exists {
			continue
		}
		n.scripts[c.script] = struct{}{}
		decoded = append(decoded, c.address)
	}
	running := n.started
	if !running {
		n.pending = append(n.pending, decoded...)
	}
	n.mu.Unlock()

	if running && len(decoded) > 0 {
		return n.rescan.Update(neutrino.AddAddrs(decoded...))
	}
	return nil
}

// onBlockConnected учитывает релевантные транзакции блока: выходы на наши адреса → UTXO,
// входы, тратящие наши UTXO → списание. Нетто-эффект пишется в историю.
func (n *neutrinoChain) onBlockConnected(height int32, header *wire.BlockHeader, txns []*btcutil.Tx) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, tx := range txns {
		msg := tx.MsgTx()
		var recv, spent int64
		for _, in := range msg.TxIn {
			if u, ok := n.utxos[in.PreviousOutPoint]; ok {
				spent += u.Value
				delete(n.utxos, in.PreviousOutPoint)
			}
		}
		txHash := msg.TxHash()
		for i, out := range msg.TxOut {
			if _, ok := n.scripts[hex.EncodeToString(out.PkScript)]; ok {
				op := wire.OutPoint{Hash: txHash, Index: uint32(i)}
				n.utxos[op] = UTXO{OutPoint: op, Value: out.Value, PkScript: out.PkScript}
				recv += out.Value
			}
		}
		if recv != 0 || spent != 0 {
			n.hist = append(n.hist, Txn{
				TxID: txHash.String(), AmountSat: recv - spent, Height: height, Time: header.Timestamp,
			})
		}
	}
	n.bestHeight = height
}

func (n *neutrinoChain) Balance() (Balance, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	var sum int64
	for _, u := range n.utxos {
		sum += u.Value
	}
	return Balance{Confirmed: sum}, nil
}

func (n *neutrinoChain) ListUTXOs() ([]UTXO, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := make([]UTXO, 0, len(n.utxos))
	for _, u := range n.utxos {
		out = append(out, u)
	}
	return out, nil
}

// Broadcast публикует транзакцию через neutrino (поверх Tor). EXPERIMENTAL: не верифицировано вживую.
func (n *neutrinoChain) Broadcast(tx *wire.MsgTx) (string, error) {
	if n.cs == nil {
		return "", errors.New("btc/neutrino: бэкенд не запущен")
	}
	if err := n.cs.SendTransaction(tx); err != nil {
		return "", err
	}
	return tx.TxHash().String(), nil
}

func (n *neutrinoChain) History() ([]Txn, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := make([]Txn, len(n.hist))
	for i, t := range n.hist {
		t.Confirmations = n.bestHeight - t.Height + 1
		out[len(n.hist)-1-i] = t // новейшие первыми
	}
	return out, nil
}

func (n *neutrinoChain) Status() Status {
	n.mu.Lock()
	h := n.bestHeight
	n.mu.Unlock()
	synced := false
	if n.cs != nil {
		synced = n.cs.IsCurrent()
		if bs, err := n.cs.BestBlock(); err == nil {
			h = bs.Height
		}
	}
	return Status{Backend: "neutrino", Synced: synced, Height: h}
}
