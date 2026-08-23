package btc

import (
	"errors"
	"fmt"
	"sort"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/btcutil/hdkeychain"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
	"github.com/btcsuite/btcwallet/wallet/txauthor"
	"github.com/btcsuite/btcwallet/wallet/txrules"
)

// changeScriptSize — размер P2WPKH-скрипта change-выхода (OP_0 + 20 байт), для оценки комиссии.
const changeScriptSize = 22

// ErrInsufficientFunds — недостаточно средств для суммы+комиссии.
var ErrInsufficientFunds = errors.New("btc: недостаточно средств")

// SendParams — вход для построения+подписи транзакции отправки. Суммы — целочисленно (сатоши).
type SendParams struct {
	Mnemonic     string  // сид (spend-ключ) — грузится только на подпись, вызывающий отвечает за гигиену
	Network      Network //
	UTXOs        []UTXO  // расходуемые выходы (из chain-бэкенда)
	ToAddress    string  // адрес получателя
	AmountSat    int64   // сумма отправки в сатоши
	FeeRatePerKB int64   // комиссия сатоши/кБ; <=0 → минимальная релей-комиссия
	ChangeIndex  uint32  // индекс следующего change-адреса (m/84'/coin'/0'/1/ChangeIndex)

	// Окна деривации для сопоставления входов ключам (обычно NextReceive+gap / NextChange+gap).
	ReceiveWindow uint32
	ChangeWindow  uint32
}

// BuiltTx — построенная и подписанная транзакция (ещё не в сети).
type BuiltTx struct {
	Tx        *wire.MsgTx
	TxID      string
	FeeSat    int64
	SendSat   int64
	ChangeSat int64 // 0, если change не потребовался
	ToAddress string
	NumInputs int
}

// BuildSignedTx строит и подписывает P2WPKH-транзакцию отправки: coin-selection и оценку комиссии
// делает аудированный btcwallet/txauthor (свой алгоритм не пишем), change идёт на свежий
// внутренний адрес, входы подписываются приватными ключами, деривированными из сида. Валидирует
// адрес (сеть + checksum) и dust. Ничего не броадкастит.
func BuildSignedTx(p SendParams) (*BuiltTx, error) {
	if p.AmountSat <= 0 {
		return nil, errors.New("btc: сумма должна быть положительной")
	}
	seenOutpoints := make(map[wire.OutPoint]struct{}, len(p.UTXOs))
	for i, u := range p.UTXOs {
		if u.Value <= 0 {
			return nil, fmt.Errorf("btc: UTXO %d имеет неположительную стоимость", i)
		}
		if len(u.PkScript) == 0 {
			return nil, fmt.Errorf("btc: UTXO %d не содержит pkScript", i)
		}
		if _, duplicate := seenOutpoints[u.OutPoint]; duplicate {
			return nil, fmt.Errorf("btc: дублированный UTXO %s", u.OutPoint)
		}
		seenOutpoints[u.OutPoint] = struct{}{}
	}
	params, err := p.Network.params()
	if err != nil {
		return nil, err
	}
	if err := ValidateAddress(p.ToAddress, p.Network); err != nil {
		return nil, err
	}
	toAddr, err := btcutil.DecodeAddress(p.ToAddress, params)
	if err != nil {
		return nil, err
	}
	pkScript, err := txscript.PayToAddrScript(toAddr)
	if err != nil {
		return nil, err
	}
	output := &wire.TxOut{Value: p.AmountSat, PkScript: pkScript}
	if txrules.IsDustOutput(output, txrules.DefaultRelayFeePerKb) {
		return nil, fmt.Errorf("btc: сумма %d сат ниже dust-порога", p.AmountSat)
	}

	acct, err := accountKey(p.Mnemonic, p.Network) // приватный account-ключ
	if err != nil {
		return nil, err
	}
	keys, err := deriveKeyMap(acct, params, p.ReceiveWindow, p.ChangeWindow)
	if err != nil {
		return nil, err
	}
	changeScript, err := scriptForChild(acct, params, chainInternal, p.ChangeIndex)
	if err != nil {
		return nil, err
	}

	feeRate := btcutil.Amount(p.FeeRatePerKB)
	if feeRate <= 0 {
		feeRate = txrules.DefaultRelayFeePerKb
	}
	changeSource := &txauthor.ChangeSource{
		NewScript:  func() ([]byte, error) { return changeScript, nil },
		ScriptSize: changeScriptSize,
	}
	authored, err := txauthor.NewUnsignedTransaction([]*wire.TxOut{output}, feeRate, makeInputSource(p.UTXOs), changeSource)
	if err != nil {
		if _, ok := err.(txauthor.InputSourceError); ok {
			return nil, ErrInsufficientFunds
		}
		return nil, err
	}

	secrets := &secretsSource{params: params, keys: keys}
	if err := txauthor.AddAllInputScripts(authored.Tx, authored.PrevScripts, authored.PrevInputValues, secrets); err != nil {
		return nil, err
	}

	var outSum int64
	for _, o := range authored.Tx.TxOut {
		outSum += o.Value
	}
	fee := int64(authored.TotalInput) - outSum
	var change int64
	if authored.ChangeIndex >= 0 {
		change = authored.Tx.TxOut[authored.ChangeIndex].Value
	}
	return &BuiltTx{
		Tx: authored.Tx, TxID: authored.Tx.TxHash().String(),
		FeeSat: fee, SendSat: p.AmountSat, ChangeSat: change,
		ToAddress: p.ToAddress, NumInputs: len(authored.Tx.TxIn),
	}, nil
}

// makeInputSource — жадный выбор входов (крупные первыми, меньше входов/комиссии). txauthor
// вызывает его с растущим target, пока не наберётся сумма+комиссия.
func makeInputSource(utxos []UTXO) txauthor.InputSource {
	sorted := append([]UTXO(nil), utxos...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Value > sorted[j].Value })
	return func(target btcutil.Amount) (btcutil.Amount, []*wire.TxIn, []btcutil.Amount, [][]byte, error) {
		var total btcutil.Amount
		var ins []*wire.TxIn
		var vals []btcutil.Amount
		var scripts [][]byte
		for i := range sorted {
			if total >= target {
				break
			}
			op := sorted[i].OutPoint
			ins = append(ins, wire.NewTxIn(&op, nil, nil))
			vals = append(vals, btcutil.Amount(sorted[i].Value))
			scripts = append(scripts, sorted[i].PkScript)
			total += btcutil.Amount(sorted[i].Value)
		}
		return total, ins, vals, scripts, nil
	}
}

// deriveKeyMap строит соответствие адрес→приватный ключ для окон приёма/change — чтобы подписать
// любой вход кошелька. Приватные ключи в памяти вне memguard (ограничение hdkeychain, докум. в docs/04 §8).
func deriveKeyMap(acct *hdkeychain.ExtendedKey, params *chaincfg.Params, recvWindow, changeWindow uint32) (map[string]*btcec.PrivateKey, error) {
	keys := map[string]*btcec.PrivateKey{}
	for _, br := range []struct {
		chain uint32
		upTo  uint32
	}{{chainExternal, recvWindow}, {chainInternal, changeWindow}} {
		for i := uint32(0); i < br.upTo; i++ {
			addr, priv, err := addrAndKey(acct, params, br.chain, i)
			if err != nil {
				return nil, err
			}
			keys[addr] = priv
		}
	}
	return keys, nil
}

// addrAndKey деривирует (bech32-адрес, приватный ключ) для ветви/индекса из приватного account-ключа.
func addrAndKey(acct *hdkeychain.ExtendedKey, params *chaincfg.Params, chain, index uint32) (string, *btcec.PrivateKey, error) {
	branch, err := acct.Derive(chain)
	if err != nil {
		return "", nil, err
	}
	child, err := branch.Derive(index)
	if err != nil {
		return "", nil, err
	}
	priv, err := child.ECPrivKey()
	if err != nil {
		return "", nil, err
	}
	addr, err := btcutil.NewAddressWitnessPubKeyHash(btcutil.Hash160(priv.PubKey().SerializeCompressed()), params)
	if err != nil {
		return "", nil, err
	}
	return addr.EncodeAddress(), priv, nil
}

// scriptForChild возвращает P2WPKH-скрипт адреса для ветви/индекса.
func scriptForChild(acct *hdkeychain.ExtendedKey, params *chaincfg.Params, chain, index uint32) ([]byte, error) {
	addr, _, err := addrAndKey(acct, params, chain, index)
	if err != nil {
		return nil, err
	}
	decoded, err := btcutil.DecodeAddress(addr, params)
	if err != nil {
		return nil, err
	}
	return txscript.PayToAddrScript(decoded)
}

// secretsSource реализует txauthor.SecretsSource: отдаёт приватный ключ по адресу входа.
type secretsSource struct {
	params *chaincfg.Params
	keys   map[string]*btcec.PrivateKey
}

func (s *secretsSource) GetKey(a btcutil.Address) (*btcec.PrivateKey, bool, error) {
	k, ok := s.keys[a.EncodeAddress()]
	if !ok {
		return nil, false, fmt.Errorf("btc: нет ключа для входа %s (вне окна деривации?)", a)
	}
	return k, true, nil // compressed pubkey (P2WPKH)
}

func (s *secretsSource) GetScript(btcutil.Address) ([]byte, error) { return nil, nil }
func (s *secretsSource) ChainParams() *chaincfg.Params             { return s.params }
