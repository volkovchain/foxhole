// Package wallet реализует подсистему горячих кошельков Foxhole — Bitcoin (BTC) и Monero (XMR).
// Данные (сиды, xpub, пароль wallet-файла monero-wallet-rpc, метаданные) хранятся в отдельном
// файле wallet.dat, зашифрованном тем же DEK, что и сейф/чат/ссылки, — то есть тоже попадают
// под duress crypto-erase. Ключи горячих кошельков — самый чувствительный актив контура: их
// компрометация означает безвозвратную потерю средств (см. docs/02-threat-model.md §1, §5.1).
//
// Этап 0 (этот файл) — только контейнер под DEK по образцу internal/chat/store.go: полноценная
// крипта/сеть кошельков (деривация BTC, драйв monero-wallet-rpc) добавляется на следующих этапах,
// заполняя поля BTCWallet/XMRWallet. Формат файла — additive JSON (omitempty + nil-guards), чтобы
// старые контуры открывались forward-compatible.
//
// Известное ограничение (как в vault/chat): секреты в памяти лежат как Go-string (неизменяемые,
// не затираются). DEK — ссылка на memguard-буфер сессии; Store его не владеет и не затирает.
// Дополнительно (Этап 3): monero-wallet-rpc держит ключи в СВОЁМ процессе, вне memguard —
// зафиксировано как ограничение в docs/04 §8.
package wallet

import (
	"encoding/json"
	"errors"
	"os"
	"sync"

	"foxhole/internal/crypto"
)

// ErrNotFound — кошелёк соответствующего типа не сконфигурирован.
var ErrNotFound = errors.New("wallet: not found")

// BTCWallet — состояние BTC-кошелька (HD, BIP84 native segwit). Секреты (Mnemonic) шифруются
// в составе wallet.dat под DEK. Заполняется на Этапе 1; здесь — форма хранения.
type BTCWallet struct {
	Network     string `json:"network"`                // "testnet" | "mainnet"
	Mnemonic    string `json:"mnemonic,omitempty"`     // BIP39-сид-фраза (под DEK)
	AccountXPub string `json:"account_xpub,omitempty"` // watch-only account-xpub (BIP84)
	NextReceive uint32 `json:"next_receive,omitempty"` // индекс следующего внешнего адреса
	NextChange  uint32 `json:"next_change,omitempty"`  // индекс следующего change-адреса
}

// XMRWallet — параметры драйва monero-wallet-rpc. Пароль wallet-файла хранится здесь (под DEK) и
// передаётся ноде через open_wallet — не кладётся открытым на ноду. Заполняется на Этапе 3.
type XMRWallet struct {
	Network    string `json:"network"`               // "stagenet" | "mainnet"
	WalletFile string `json:"wallet_file,omitempty"` // имя wallet-файла на стороне monero-wallet-rpc
	WalletPass string `json:"wallet_pass,omitempty"` // пароль wallet-файла (под DEK)
}

// Store — расшифрованное хранилище кошельков в памяти, привязанное к файлу и DEK.
// Потокобезопасно (web-driven, по образцу chat.Store): мьютекс сериализует доступ.
type Store struct {
	mu   sync.Mutex
	path string
	dek  []byte
	btc  *BTCWallet
	xmr  *XMRWallet
}

type fileModel struct {
	BTC *BTCWallet `json:"btc,omitempty"`
	XMR *XMRWallet `json:"xmr,omitempty"`
}

// Create создаёт пустое хранилище кошельков.
func Create(path string, dek []byte) (*Store, error) {
	s := &Store{path: path, dek: dek}
	if err := s.Save(); err != nil {
		return nil, err
	}
	return s, nil
}

// Open читает и расшифровывает хранилище под dek.
func Open(path string, dek []byte) (*Store, error) {
	blob, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	plain, err := crypto.Decrypt(dek, blob)
	if err != nil {
		return nil, err
	}
	defer crypto.Zero(plain)
	var fm fileModel
	if err := json.Unmarshal(plain, &fm); err != nil {
		return nil, err
	}
	return &Store{path: path, dek: dek, btc: fm.BTC, xmr: fm.XMR}, nil
}

// OpenOrCreate открывает хранилище, создавая пустое, если файла ещё нет (миграция контуров,
// созданных до появления кошельков).
func OpenOrCreate(path string, dek []byte) (*Store, error) {
	s, err := Open(path, dek)
	if errors.Is(err, os.ErrNotExist) {
		return Create(path, dek)
	}
	return s, err
}

// Save сериализует и атомарно записывает зашифрованное хранилище.
func (s *Store) Save() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saveLocked()
}

func (s *Store) saveLocked() error {
	plain, err := json.Marshal(fileModel{BTC: s.btc, XMR: s.xmr})
	if err != nil {
		return err
	}
	blob, err := crypto.Encrypt(s.dek, plain)
	crypto.Zero(plain)
	if err != nil {
		return err
	}
	return crypto.WriteFileAtomic(s.path, blob, 0o600)
}

// --- BTC ---

// HasBTC сообщает, сконфигурирован ли BTC-кошелёк.
func (s *Store) HasBTC() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.btc != nil
}

// BTC возвращает копию состояния BTC-кошелька (или ErrNotFound, если не сконфигурирован).
func (s *Store) BTC() (BTCWallet, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.btc == nil {
		return BTCWallet{}, ErrNotFound
	}
	return *s.btc, nil
}

// SetBTC заменяет состояние BTC-кошелька и сохраняет.
func (s *Store) SetBTC(w BTCWallet) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	previous := s.btc
	cp := w
	s.btc = &cp
	if err := s.saveLocked(); err != nil {
		s.btc = previous
		return err
	}
	return nil
}

// --- XMR ---

// HasXMR сообщает, сконфигурирован ли XMR-кошелёк.
func (s *Store) HasXMR() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.xmr != nil
}

// XMR возвращает копию параметров XMR-кошелька (или ErrNotFound, если не сконфигурирован).
func (s *Store) XMR() (XMRWallet, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.xmr == nil {
		return XMRWallet{}, ErrNotFound
	}
	return *s.xmr, nil
}

// SetXMR заменяет параметры XMR-кошелька и сохраняет.
func (s *Store) SetXMR(w XMRWallet) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	previous := s.xmr
	cp := w
	s.xmr = &cp
	if err := s.saveLocked(); err != nil {
		s.xmr = previous
		return err
	}
	return nil
}
