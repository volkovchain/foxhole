package wallet

import (
	"context"
	"errors"

	"foxhole/internal/wallet/xmr"
)

// InitXMR сохраняет параметры XMR-кошелька (сеть, имя wallet-файла, пароль wallet-файла под DEK).
// Ключи Monero живут в процессе monero-wallet-rpc — Foxhole хранит только пароль (docs/04 §8).
func (s *Store) InitXMR(network, walletFile, walletPass string) error {
	if network != "stagenet" && network != "mainnet" {
		return errors.New("wallet: неизвестная сеть XMR (ожидается stagenet|mainnet)")
	}
	if walletFile == "" {
		return errors.New("wallet: укажите имя wallet-файла")
	}
	return s.SetXMR(XMRWallet{Network: network, WalletFile: walletFile, WalletPass: walletPass})
}

// XMRService связывает параметры XMR-кошелька (Store) с monero-wallet-rpc (loopback). Жизненный
// цикл привязан к сессии: Start → open_wallet, Stop → close_wallet (ключи не переживают сессию).
type XMRService struct {
	store *Store
	rpc   *xmr.Client
	net   string
}

// NewXMRService создаёт сервис поверх Store и RPC-клиента monero-wallet-rpc.
func NewXMRService(store *Store, rpc *xmr.Client) *XMRService {
	return &XMRService{store: store, rpc: rpc}
}

// WithContext возвращает request-scoped view, чьи RPC отменяются вместе с ctx.
func (x *XMRService) WithContext(ctx context.Context) *XMRService {
	clone := *x
	clone.rpc = x.rpc.WithContext(ctx)
	return &clone
}

// Start открывает wallet-файл на ноде (пароль — из-под DEK).
func (x *XMRService) Start() error {
	xw, err := x.store.XMR()
	if err != nil {
		return err
	}
	if err := x.rpc.OpenWallet(xw.WalletFile, xw.WalletPass); err != nil {
		return err
	}
	x.net = xw.Network
	return nil
}

// Stop закрывает кошелёк на ноде (ключи выгружаются из процесса wallet-rpc).
func (x *XMRService) Stop() error { return x.rpc.CloseWallet() }

// CreateWallet создаёт новый wallet-файл на ноде (сид генерирует monero-wallet-rpc).
func (x *XMRService) CreateWallet(walletFile, walletPass string) error {
	return x.rpc.CreateWallet(walletFile, walletPass, "English")
}

func (x *XMRService) Network() string                  { return x.net }
func (x *XMRService) Balance() (xmr.Balance, error)    { return x.rpc.GetBalance() }
func (x *XMRService) Address() (string, error)         { return x.rpc.GetAddress() }
func (x *XMRService) NewSubaddress() (string, error)   { return x.rpc.CreateAddress("") }
func (x *XMRService) History() ([]xmr.Transfer, error) { return x.rpc.GetTransfers() }

// ValidateAddress проверяет адрес получателя силами ноды (checksum + сеть).
func (x *XMRService) ValidateAddress(addr string) (bool, error) { return x.rpc.ValidateAddress(addr) }

// Mnemonic возвращает 25-словный сид открытого кошелька — для ОДНОРАЗОВОГО показа владельцу
// сразу после создания (бэкап). Сид — master-секрет; не логировать, не хранить.
func (x *XMRService) Mnemonic() (string, error) { return x.rpc.QueryKey("mnemonic") }

// Send инициирует перевод (построение+подпись+бродкаст делает monero-wallet-rpc). Приоритет 0 = default.
func (x *XMRService) Send(address string, amountPico uint64) (xmr.TransferResult, error) {
	return x.rpc.Transfer(address, amountPico, 0)
}
