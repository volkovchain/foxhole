package wallet

import (
	"fmt"
	"sync"

	"foxhole/internal/wallet/btc"
)

// btcGapLimit — стандартное окно BIP44: сколько адресов сверх использованных отслеживать/сканировать.
const btcGapLimit = 20

// BIP32 допускает только non-hardened child-индексы [0, 2^31). Проверяем границу до
// арифметики uint32, иначе повреждённый счётчик может обернуться к address/0 и переиспользовать его.
const btcMaxChildIndex = uint32(1<<31 - 1)

func btcDerivationWindow(next uint32) (uint32, error) {
	upper := uint64(next) + uint64(btcGapLimit)
	if upper > uint64(btcMaxChildIndex)+1 {
		return 0, fmt.Errorf("wallet: BTC child-индекс %d вне допустимого BIP32-окна", next)
	}
	return uint32(upper), nil
}

// InitBTC инициализирует BTC-кошелёк из BIP39-мнемоники: деривирует и сохраняет watch-only
// account-xpub вместе с сидом (под DEK). Сид нужен только для подписи отправки (Этап 2).
func (s *Store) InitBTC(mnemonic string, net btc.Network) error {
	if !btc.ValidateMnemonic(mnemonic) {
		return btc.ErrInvalidMnemonic
	}
	xpub, err := btc.AccountXPub(mnemonic, net)
	if err != nil {
		return err
	}
	return s.SetBTC(BTCWallet{Network: string(net), Mnemonic: mnemonic, AccountXPub: xpub})
}

// BTCNetwork возвращает сеть BTC-кошелька (и признак наличия кошелька).
func (s *Store) BTCNetwork() (btc.Network, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.btc == nil {
		return "", false
	}
	return btc.Network(s.btc.Network), true
}

// CurrentReceiveAddress возвращает текущий (ещё не «израсходованный») адрес приёма — индекс
// NextReceive. Индекс НЕ продвигается (одна и та же страница показывает один и тот же адрес).
func (s *Store) CurrentReceiveAddress() (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.btc == nil {
		return "", ErrNotFound
	}
	return btc.Address(s.btc.AccountXPub, btc.Network(s.btc.Network), false, s.btc.NextReceive)
}

// NewReceiveAddress продвигает индекс приёма (защита от повторного использования адреса) и
// возвращает свежий адрес. Сохраняет состояние атомарно.
func (s *Store) NewReceiveAddress() (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.btc == nil {
		return "", ErrNotFound
	}
	if s.btc.NextReceive >= btcMaxChildIndex {
		return "", fmt.Errorf("wallet: BTC receive-индекс исчерпан")
	}
	s.btc.NextReceive++
	addr, err := btc.Address(s.btc.AccountXPub, btc.Network(s.btc.Network), false, s.btc.NextReceive)
	if err != nil {
		s.btc.NextReceive-- // откат при ошибке деривации
		return "", err
	}
	if err := s.saveLocked(); err != nil {
		s.btc.NextReceive--
		return "", err
	}
	return addr, nil
}

// AdvanceChange продвигает индекс change-адреса (после того как текущий использован в отправке).
func (s *Store) AdvanceChange() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.btc == nil {
		return ErrNotFound
	}
	if s.btc.NextChange >= btcMaxChildIndex {
		return fmt.Errorf("wallet: BTC change-индекс исчерпан")
	}
	s.btc.NextChange++
	if err := s.saveLocked(); err != nil {
		s.btc.NextChange--
		return err
	}
	return nil
}

// BTCWatchList возвращает адреса приёма и change в пределах окна gap-limit — для регистрации в
// chain-бэкенде (watch-only). Деривация из xpub, без приватного сида.
func (s *Store) BTCWatchList() ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.btc == nil {
		return nil, ErrNotFound
	}
	net := btc.Network(s.btc.Network)
	xpub := s.btc.AccountXPub
	receiveUpTo, err := btcDerivationWindow(s.btc.NextReceive)
	if err != nil {
		return nil, err
	}
	changeUpTo, err := btcDerivationWindow(s.btc.NextChange)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, br := range []struct {
		change bool
		upTo   uint32
	}{
		{false, receiveUpTo},
		{true, changeUpTo},
	} {
		for i := uint32(0); i < br.upTo; i++ {
			a, err := btc.Address(xpub, net, br.change, i)
			if err != nil {
				return nil, err
			}
			out = append(out, a)
		}
	}
	return out, nil
}

// BTCService связывает состояние BTC-кошелька (Store) с живым chain-бэкендом (btc.Chain).
// Жизненный цикл привязан к сессии: Start при разблокировке, Stop при lock/idle/duress —
// сетевой клиент не переживает сессию (инвариант средств, см. docs/02 §5.1).
type BTCService struct {
	store  *Store
	chain  btc.Chain
	sendMu sync.Mutex
}

// NewBTCService создаёт сервис поверх Store и chain-бэкенда (offline или neutrino).
func NewBTCService(store *Store, chain btc.Chain) *BTCService {
	return &BTCService{store: store, chain: chain}
}

// Start регистрирует watch-адреса и запускает chain-бэкенд.
func (b *BTCService) Start() error {
	watch, err := b.store.BTCWatchList()
	if err != nil {
		return err
	}
	if err := b.chain.Watch(watch); err != nil {
		return err
	}
	return b.chain.Start()
}

// Stop останавливает chain-бэкенд.
func (b *BTCService) Stop() error { return b.chain.Stop() }

// CurrentReceiveAddress / NewReceiveAddress проксируют Store, дополнительно регистрируя свежий
// адрес в chain-бэкенде.
func (b *BTCService) CurrentReceiveAddress() (string, error) { return b.store.CurrentReceiveAddress() }

func (b *BTCService) NewReceiveAddress() (string, error) {
	addr, err := b.store.NewReceiveAddress()
	if err != nil {
		return "", err
	}
	if err := b.chain.Watch([]string{addr}); err != nil {
		return "", err
	}
	return addr, nil
}

func (b *BTCService) Balance() (btc.Balance, error) { return b.chain.Balance() }
func (b *BTCService) History() ([]btc.Txn, error)   { return b.chain.History() }
func (b *BTCService) Status() btc.Status            { return b.chain.Status() }

// PrepareSend строит и подписывает транзакцию отправки, но НЕ броадкастит (для экрана
// подтверждения: показать получателя/сумму/комиссию). Сид грузится только здесь.
func (b *BTCService) PrepareSend(toAddr string, amountSat, feeRatePerKB int64) (*btc.BuiltTx, error) {
	bw, err := b.store.BTC()
	if err != nil {
		return nil, err
	}
	receiveWindow, err := btcDerivationWindow(bw.NextReceive)
	if err != nil {
		return nil, err
	}
	changeWindow, err := btcDerivationWindow(bw.NextChange)
	if err != nil {
		return nil, err
	}
	utxos, err := b.chain.ListUTXOs()
	if err != nil {
		return nil, err
	}
	return btc.BuildSignedTx(btc.SendParams{
		Mnemonic: bw.Mnemonic, Network: btc.Network(bw.Network), UTXOs: utxos,
		ToAddress: toAddr, AmountSat: amountSat, FeeRatePerKB: feeRatePerKB,
		ChangeIndex:   bw.NextChange,
		ReceiveWindow: receiveWindow,
		ChangeWindow:  changeWindow,
	})
}

// Send строит, подписывает и БРОАДКАСТИТ транзакцию через chain-бэкенд (Tor). При наличии change
// сначала durable-резервирует следующий индекс. Если broadcast затем откажет, останется безопасный
// gap, зато никакой принятый сетью перевод не сможет повторно использовать change-адрес.
func (b *BTCService) Send(toAddr string, amountSat, feeRatePerKB int64) (*btc.BuiltTx, error) {
	b.sendMu.Lock()
	defer b.sendMu.Unlock()

	built, err := b.PrepareSend(toAddr, amountSat, feeRatePerKB)
	if err != nil {
		return nil, err
	}
	if built.ChangeSat > 0 {
		if err := b.store.AdvanceChange(); err != nil {
			return nil, fmt.Errorf("wallet: не удалось сохранить новый change-индекс до broadcast: %w", err)
		}
	}
	txid, err := b.chain.Broadcast(built.Tx)
	if err != nil {
		return nil, err
	}
	built.TxID = txid
	return built, nil
}
