package xmr

// Типизированные методы monero-wallet-rpc, нужные кошельку Foxhole. Суммы — piconero (uint64).

// Balance — баланс аккаунта в piconero.
type Balance struct {
	Total    uint64 // общий (balance)
	Unlocked uint64 // разблокированный (доступный к трате)
}

// Transfer — запись истории перевода.
type Transfer struct {
	TxID          string
	AmountPico    uint64
	FeePico       uint64
	Incoming      bool
	Confirmations uint64
	Timestamp     int64 // unix-время блока
}

// CreateWallet создаёт новый детерминированный wallet-файл на стороне monero-wallet-rpc
// (сид генерирует нода). language — язык мнемоники ("English" по умолчанию).
func (c *Client) CreateWallet(filename, password, language string) error {
	if language == "" {
		language = "English"
	}
	return c.call("create_wallet", map[string]any{"filename": filename, "password": password, "language": language}, nil)
}

// OpenWallet открывает wallet-файл на стороне monero-wallet-rpc (пароль передаётся из-под DEK).
// monero-wallet-rpc сам закрывает предыдущий открытый кошелёк.
func (c *Client) OpenWallet(filename, password string) error {
	return c.call("open_wallet", map[string]any{"filename": filename, "password": password}, nil)
}

// QueryKey возвращает ключ открытого кошелька: key_type "mnemonic" — 25-словный сид (для
// одноразового показа владельцу при создании), "view_key"/"spend_key" — соответствующие ключи.
// Сид — master-секрет кошелька; вызывающий обязан обращаться с ним как с секретом (не логировать).
func (c *Client) QueryKey(keyType string) (string, error) {
	var r struct {
		Key string `json:"key"`
	}
	if err := c.call("query_key", map[string]any{"key_type": keyType}, &r); err != nil {
		return "", err
	}
	return r.Key, nil
}

// CloseWallet закрывает текущий кошелёк (вызывать на lock/idle/duress — ключи не переживают сессию).
func (c *Client) CloseWallet() error {
	return c.call("close_wallet", nil, nil)
}

// GetBalance возвращает баланс основного аккаунта (index 0) в piconero.
func (c *Client) GetBalance() (Balance, error) {
	var r struct {
		Balance         uint64 `json:"balance"`
		UnlockedBalance uint64 `json:"unlocked_balance"`
	}
	if err := c.call("get_balance", map[string]any{"account_index": 0}, &r); err != nil {
		return Balance{}, err
	}
	return Balance{Total: r.Balance, Unlocked: r.UnlockedBalance}, nil
}

// GetAddress возвращает основной адрес аккаунта 0 (primary address).
func (c *Client) GetAddress() (string, error) {
	var r struct {
		Address string `json:"address"`
	}
	if err := c.call("get_address", map[string]any{"account_index": 0}, &r); err != nil {
		return "", err
	}
	return r.Address, nil
}

// CreateAddress создаёт новый субадрес в аккаунте 0 (свежий адрес приёма — защита от reuse).
func (c *Client) CreateAddress(label string) (string, error) {
	var r struct {
		Address string `json:"address"`
	}
	if err := c.call("create_address", map[string]any{"account_index": 0, "label": label}, &r); err != nil {
		return "", err
	}
	return r.Address, nil
}

// ValidateAddress проверяет адрес силами ноды (checksum + соответствие сети). Возвращает валидность.
func (c *Client) ValidateAddress(address string) (bool, error) {
	var r struct {
		Valid bool `json:"valid"`
	}
	if err := c.call("validate_address", map[string]any{"address": address}, &r); err != nil {
		return false, err
	}
	return r.Valid, nil
}

// GetTransfers возвращает историю (входящие/исходящие/ожидающие), новейшие первыми.
func (c *Client) GetTransfers() ([]Transfer, error) {
	var r struct {
		In      []transferEntry `json:"in"`
		Out     []transferEntry `json:"out"`
		Pending []transferEntry `json:"pending"`
		Pool    []transferEntry `json:"pool"`
	}
	params := map[string]any{"in": true, "out": true, "pending": true, "pool": true, "account_index": 0}
	if err := c.call("get_transfers", params, &r); err != nil {
		return nil, err
	}
	var out []Transfer
	add := func(entries []transferEntry, incoming bool) {
		for _, e := range entries {
			out = append(out, Transfer{
				TxID: e.TxID, AmountPico: e.Amount, FeePico: e.Fee,
				Incoming: incoming, Confirmations: e.Confirmations, Timestamp: e.Timestamp,
			})
		}
	}
	add(r.In, true)
	add(r.Pool, true)
	add(r.Out, false)
	add(r.Pending, false)
	return out, nil
}

type transferEntry struct {
	TxID          string `json:"txid"`
	Amount        uint64 `json:"amount"`
	Fee           uint64 `json:"fee"`
	Confirmations uint64 `json:"confirmations"`
	Timestamp     int64  `json:"timestamp"`
}

// TransferResult — итог перевода.
type TransferResult struct {
	TxHash     string
	AmountPico uint64
	FeePico    uint64
}

// Transfer строит, подписывает и отправляет перевод (всё делает monero-wallet-rpc). amountPico —
// сумма в piconero. priority: 0=default..3. monero-wallet-rpc сам считает комиссию.
func (c *Client) Transfer(address string, amountPico uint64, priority uint) (TransferResult, error) {
	params := map[string]any{
		"destinations":  []map[string]any{{"amount": amountPico, "address": address}},
		"account_index": 0,
		"priority":      priority,
		"get_tx_key":    false,
	}
	var r struct {
		TxHash string `json:"tx_hash"`
		Amount uint64 `json:"amount"`
		Fee    uint64 `json:"fee"`
	}
	if err := c.call("transfer", params, &r); err != nil {
		return TransferResult{}, err
	}
	return TransferResult{TxHash: r.TxHash, AmountPico: r.Amount, FeePico: r.Fee}, nil
}
