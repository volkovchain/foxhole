// Package btc реализует BTC-часть горячего кошелька Foxhole: HD-деривация (BIP39/BIP32/BIP84,
// native segwit / bech32) и watch-only-доступ к балансу/истории через chain-бэкенд (см. chain.go).
//
// КРИТИЧНО ДЛЯ СРЕДСТВ: ошибка деривации адреса = приём средств на чужой/невосстановимый адрес.
// Поэтому вся деривация покрыта официальными тест-векторами BIP84 (hd_test.go) — золотой якорь,
// защищающий от случайного изменения поведения. Своя крипта здесь НЕ пишется: примитивы —
// btcsuite (hdkeychain/btcutil) и tyler-smith/go-bip39.
//
// Модель горячности — watch-only-hot: для приёма/баланса/истории достаточно account-xpub
// (публичного расширенного ключа); приватный сид грузится только на подпись отправки (Этап 2).
package btc

import (
	"errors"
	"fmt"

	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/btcutil/hdkeychain"
	"github.com/btcsuite/btcd/chaincfg"
	bip39 "github.com/tyler-smith/go-bip39"
)

// ErrInvalidMnemonic — BIP39-фраза не прошла проверку чек-суммы.
var ErrInvalidMnemonic = errors.New("btc: invalid BIP39 mnemonic")

// Network — сеть BTC-кошелька. Начинаем на testnet (см. docs/05 — старт с малых сумм).
type Network string

const (
	Mainnet Network = "mainnet"
	Testnet Network = "testnet"
)

const purposeBIP84 uint32 = 84 // BIP84: native segwit (P2WPKH, bech32)

// Ветви HD по BIP44/84: 0 — внешняя (приём), 1 — внутренняя (change).
const (
	chainExternal uint32 = 0
	chainInternal uint32 = 1
)

// params возвращает параметры сети btcsuite.
func (n Network) params() (*chaincfg.Params, error) {
	switch n {
	case Mainnet:
		return &chaincfg.MainNetParams, nil
	case Testnet:
		return &chaincfg.TestNet3Params, nil
	default:
		return nil, fmt.Errorf("btc: неизвестная сеть %q", n)
	}
}

// coinType — BIP44 coin_type: 0 для mainnet, 1 для всех тестовых сетей.
func (n Network) coinType() uint32 {
	if n == Mainnet {
		return 0
	}
	return 1
}

// NewMnemonic генерирует BIP39-фразу заданной энтропии (128 бит → 12 слов, 256 → 24 слова).
func NewMnemonic(entropyBits int) (string, error) {
	entropy, err := bip39.NewEntropy(entropyBits)
	if err != nil {
		return "", err
	}
	return bip39.NewMnemonic(entropy)
}

// ValidateMnemonic проверяет чек-сумму BIP39-фразы.
func ValidateMnemonic(mnemonic string) bool { return bip39.IsMnemonicValid(mnemonic) }

// accountKey деривирует приватный расширенный ключ аккаунта m/84'/coin'/0' из мнемоники.
// Приватный — используется только на подпись (Этап 2); для watch-only берём Neuter() (AccountXPub).
func accountKey(mnemonic string, net Network) (*hdkeychain.ExtendedKey, error) {
	if !bip39.IsMnemonicValid(mnemonic) {
		return nil, ErrInvalidMnemonic
	}
	params, err := net.params()
	if err != nil {
		return nil, err
	}
	seed := bip39.NewSeed(mnemonic, "") // без BIP39-passphrase (25-е слово не используем)
	master, err := hdkeychain.NewMaster(seed, params)
	if err != nil {
		return nil, err
	}
	// m/84' → m/84'/coin' → m/84'/coin'/0'
	purpose, err := master.Derive(hdkeychain.HardenedKeyStart + purposeBIP84)
	if err != nil {
		return nil, err
	}
	coin, err := purpose.Derive(hdkeychain.HardenedKeyStart + net.coinType())
	if err != nil {
		return nil, err
	}
	return coin.Derive(hdkeychain.HardenedKeyStart + 0)
}

// AccountXPub возвращает watch-only account-xpub (m/84'/coin'/0', публичный) для хранения в Store.
// Из него деривируются все адреса приёма/change без доступа к приватному сиду.
func AccountXPub(mnemonic string, net Network) (string, error) {
	acct, err := accountKey(mnemonic, net)
	if err != nil {
		return "", err
	}
	pub, err := acct.Neuter()
	if err != nil {
		return "", err
	}
	return pub.String(), nil
}

// address деривирует P2WPKH bech32-адрес по ветви/индексу из расширенного ключа аккаунта
// (приватного или публичного — ветвь/индекс не-hardened, деривация из xpub допустима).
func address(acct *hdkeychain.ExtendedKey, params *chaincfg.Params, chain, index uint32) (string, error) {
	branch, err := acct.Derive(chain)
	if err != nil {
		return "", err
	}
	child, err := branch.Derive(index)
	if err != nil {
		return "", err
	}
	pub, err := child.ECPubKey()
	if err != nil {
		return "", err
	}
	addr, err := btcutil.NewAddressWitnessPubKeyHash(btcutil.Hash160(pub.SerializeCompressed()), params)
	if err != nil {
		return "", err
	}
	return addr.EncodeAddress(), nil
}

// Address деривирует адрес приёма (change=false) или change (change=true) по индексу из account-xpub.
func Address(accountXPub string, net Network, change bool, index uint32) (string, error) {
	params, err := net.params()
	if err != nil {
		return "", err
	}
	acct, err := hdkeychain.NewKeyFromString(accountXPub)
	if err != nil {
		return "", err
	}
	chain := chainExternal
	if change {
		chain = chainInternal
	}
	return address(acct, params, chain, index)
}

// ValidateAddress проверяет, что addr — корректный bech32/адрес именно для сети net
// (защита от отправки в mainnet-адрес из testnet-кошелька и наоборот).
func ValidateAddress(addr string, net Network) error {
	params, err := net.params()
	if err != nil {
		return err
	}
	decoded, err := btcutil.DecodeAddress(addr, params)
	if err != nil {
		return fmt.Errorf("btc: неверный адрес: %w", err)
	}
	if !decoded.IsForNet(params) {
		return fmt.Errorf("btc: адрес не для сети %s", net)
	}
	return nil
}
