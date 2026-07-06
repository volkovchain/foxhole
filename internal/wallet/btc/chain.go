package btc

import (
	"errors"
	"sort"
	"sync"
	"time"

	"github.com/btcsuite/btcd/wire"
)

// Balance — баланс кошелька в САТОШИ (int64, без float — деньги только целочисленно).
type Balance struct {
	Confirmed   int64 // подтверждённые
	Unconfirmed int64 // в мемпуле/0-conf
}

// Txn — запись истории: чистый эффект транзакции на кошелёк (+приём/−отправка) в сатоши.
type Txn struct {
	TxID          string
	AmountSat     int64 // знаковый нетто-эффект на watched-адреса
	Height        int32 // 0 = не подтверждена
	Confirmations int32
	Time          time.Time
}

// UTXO — расходуемый непотраченный выход кошелька (для построения транзакции отправки).
type UTXO struct {
	OutPoint wire.OutPoint
	Value    int64 // сатоши
	PkScript []byte
	Address  string // по возможности; для подписи не требуется (адрес извлекается из PkScript)
}

// Status — состояние синхронизации chain-бэкенда для честного отображения в UI.
type Status struct {
	Backend string // "offline" | "neutrino"
	Synced  bool   // достигнут ли кончик цепи
	Height  int32  // текущая известная высота
}

// Chain — источник данных о блокчейне для watch-only BTC-кошелька. Реализации:
//   - offlineChain — офлайн-заглушка (адреса приёма работают, баланс недоступен) и тестовый стаб;
//   - neutrinoChain — боевой лёгкий клиент BIP157/158 поверх Tor (EXPERIMENTAL, см. neutrino.go).
//
// Весь сетевой доступ ЛЮБОЙ реализации обязан идти только через Tor (инвариант проекта).
type Chain interface {
	Start() error
	Stop() error
	// Watch регистрирует адреса для отслеживания (идемпотентно).
	Watch(addrs []string) error
	Balance() (Balance, error)
	// History возвращает известные транзакции, новейшие первыми.
	History() ([]Txn, error)
	// ListUTXOs возвращает расходуемые непотраченные выходы (для отправки).
	ListUTXOs() ([]UTXO, error)
	// Broadcast публикует подписанную транзакцию в сеть (через Tor) и возвращает txid.
	Broadcast(tx *wire.MsgTx) (string, error)
	Status() Status
}

// offlineChain — Chain без сетевого бэкенда. По умолчанию баланс/история недоступны (Synced=false):
// это честно отражает «адреса деривируются, но цепь не подключена». Также служит настраиваемым
// стабом в тестах/httptest (SetBalance/SetHistory), чтобы проверять UI без реальной сети.
type offlineChain struct {
	mu         sync.Mutex
	watched    map[string]struct{}
	bal        Balance
	hist       []Txn
	utxos      []UTXO
	broadcasts []*wire.MsgTx // записанные отправки (стаб/тест)
	synced     bool          // тест может выставить true, имитируя синхронизированную цепь
}

// NewOffline создаёт офлайн-Chain (адреса приёма работают, баланс/история пусты и не синхронизированы).
func NewOffline() Chain {
	return &offlineChain{watched: map[string]struct{}{}}
}

func (o *offlineChain) Start() error { return nil }
func (o *offlineChain) Stop() error  { return nil }

func (o *offlineChain) Watch(addrs []string) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, a := range addrs {
		o.watched[a] = struct{}{}
	}
	return nil
}

func (o *offlineChain) Balance() (Balance, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.bal, nil
}

func (o *offlineChain) History() ([]Txn, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	out := make([]Txn, len(o.hist))
	copy(out, o.hist)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Time.After(out[j].Time) })
	return out, nil
}

func (o *offlineChain) ListUTXOs() ([]UTXO, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	out := make([]UTXO, len(o.utxos))
	copy(out, o.utxos)
	return out, nil
}

// Broadcast: офлайн (без синхронизированного бэкенда) отправка невозможна — честный отказ.
// Синхронизированный стаб записывает транзакцию и возвращает её txid (для тестов).
func (o *offlineChain) Broadcast(tx *wire.MsgTx) (string, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if !o.synced {
		return "", errors.New("btc: chain-бэкенд offline — отправка недоступна (нужен синхронизированный бэкенд)")
	}
	o.broadcasts = append(o.broadcasts, tx)
	return tx.TxHash().String(), nil
}

func (o *offlineChain) Status() Status {
	o.mu.Lock()
	defer o.mu.Unlock()
	return Status{Backend: "offline", Synced: o.synced}
}

// NewStubChain создаёт синхронизированный офлайн-Chain с заданными балансом/историей/UTXO — для
// тестов и httptest UI без реальной сети (по образцу chat.NewLoopbackTransport).
func NewStubChain(bal Balance, hist []Txn, utxos []UTXO) Chain {
	return &offlineChain{watched: map[string]struct{}{}, bal: bal, hist: hist, utxos: utxos, synced: true}
}
