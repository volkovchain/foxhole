package btc

import (
	"bytes"
	"errors"
	"testing"

	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
)

// scriptOf возвращает P2WPKH-скрипт и адрес приёма/change index в testnet-кошельке из bip84Mnemonic.
func scriptOf(t *testing.T, change bool, index uint32) ([]byte, string) {
	t.Helper()
	xpub, err := AccountXPub(bip84Mnemonic, Testnet)
	if err != nil {
		t.Fatal(err)
	}
	addr, err := Address(xpub, Testnet, change, index)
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
	return script, addr
}

// fakeUTXO создаёт UTXO с уникальным txid.
func fakeUTXO(t *testing.T, seed byte, value int64, script []byte) UTXO {
	t.Helper()
	var h chainhash.Hash
	h[0] = seed
	return UTXO{OutPoint: wire.OutPoint{Hash: h, Index: 0}, Value: value, PkScript: script}
}

// TestBuildSignedTxVerifies — денежно-критичный тест: строим и подписываем реальную testnet-tx из
// фиксированных UTXO, затем ПРОВЕРЯЕМ каждую подпись движком txscript. Успех = подпись корректна
// (без сети). Проверяем также баланс сумм: вход = выход + комиссия.
func TestBuildSignedTxVerifies(t *testing.T) {
	recvScript, _ := scriptOf(t, false, 0)
	// два входа по 0.001 BTC на адресе приёма index 0
	utxos := []UTXO{
		fakeUTXO(t, 0x01, 100_000, recvScript),
		fakeUTXO(t, 0x02, 100_000, recvScript),
	}
	// получатель — валидный testnet-адрес (адрес приёма index 5 того же кошелька — не важно чей)
	_, toAddr := scriptOf(t, false, 5)

	built, err := BuildSignedTx(SendParams{
		Mnemonic: bip84Mnemonic, Network: Testnet, UTXOs: utxos,
		ToAddress: toAddr, AmountSat: 150_000, FeeRatePerKB: 2000,
		ChangeIndex: 0, ReceiveWindow: 10, ChangeWindow: 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	if built.NumInputs != 2 {
		t.Fatalf("ожидалось 2 входа, got %d", built.NumInputs)
	}
	if built.FeeSat <= 0 {
		t.Fatalf("комиссия должна быть > 0, got %d", built.FeeSat)
	}
	if built.ChangeSat <= 0 {
		t.Fatalf("ожидался change-выход, got %d", built.ChangeSat)
	}

	// баланс: сумма входов = сумма выходов + комиссия
	var inSum, outSum int64 = 0, 0
	for _, u := range utxos {
		inSum += u.Value
	}
	for _, o := range built.Tx.TxOut {
		outSum += o.Value
	}
	if inSum != outSum+built.FeeSat {
		t.Fatalf("баланс не сходится: вход %d != выход %d + комиссия %d", inSum, outSum, built.FeeSat)
	}

	// КРИТИЧНО: проверяем подпись каждого входа движком скриптов
	prevOuts := map[wire.OutPoint]*wire.TxOut{}
	for _, u := range utxos {
		prevOuts[u.OutPoint] = &wire.TxOut{Value: u.Value, PkScript: u.PkScript}
	}
	fetcher := txscript.NewMultiPrevOutFetcher(prevOuts)
	sigHashes := txscript.NewTxSigHashes(built.Tx, fetcher)
	for i, in := range built.Tx.TxIn {
		prev := prevOuts[in.PreviousOutPoint]
		vm, err := txscript.NewEngine(prev.PkScript, built.Tx, i, txscript.StandardVerifyFlags,
			nil, sigHashes, prev.Value, fetcher)
		if err != nil {
			t.Fatalf("вход %d: NewEngine: %v", i, err)
		}
		if err := vm.Execute(); err != nil {
			t.Fatalf("вход %d: подпись НЕ прошла проверку: %v", i, err)
		}
	}
}

// TestBuildSignedTxRejectsBadAddress — адрес другой сети (mainnet) отвергается до подписи.
func TestBuildSignedTxRejectsBadAddress(t *testing.T) {
	recvScript, _ := scriptOf(t, false, 0)
	_, err := BuildSignedTx(SendParams{
		Mnemonic: bip84Mnemonic, Network: Testnet,
		UTXOs:     []UTXO{fakeUTXO(t, 0x01, 100_000, recvScript)},
		ToAddress: "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu", // mainnet-адрес
		AmountSat: 50_000, ReceiveWindow: 5, ChangeWindow: 5,
	})
	if err == nil {
		t.Fatal("mainnet-адрес принят в testnet-отправке")
	}
}

// TestBuildSignedTxDust — сумма ниже dust-порога отвергается.
func TestBuildSignedTxDust(t *testing.T) {
	recvScript, _ := scriptOf(t, false, 0)
	_, toAddr := scriptOf(t, false, 3)
	_, err := BuildSignedTx(SendParams{
		Mnemonic: bip84Mnemonic, Network: Testnet,
		UTXOs:     []UTXO{fakeUTXO(t, 0x01, 100_000, recvScript)},
		ToAddress: toAddr, AmountSat: 100, ReceiveWindow: 5, ChangeWindow: 5,
	})
	if err == nil {
		t.Fatal("dust-сумма принята")
	}
}

// TestBuildSignedTxInsufficient — недостаточно средств → ErrInsufficientFunds.
func TestBuildSignedTxInsufficient(t *testing.T) {
	recvScript, _ := scriptOf(t, false, 0)
	_, toAddr := scriptOf(t, false, 3)
	_, err := BuildSignedTx(SendParams{
		Mnemonic: bip84Mnemonic, Network: Testnet,
		UTXOs:     []UTXO{fakeUTXO(t, 0x01, 10_000, recvScript)},
		ToAddress: toAddr, AmountSat: 50_000, ReceiveWindow: 5, ChangeWindow: 5,
	})
	if err != ErrInsufficientFunds {
		t.Fatalf("err=%v, want ErrInsufficientFunds", err)
	}
}

// быстрый sanity: подписанные входы непусты (witness присутствует)
func TestSignedInputsHaveWitness(t *testing.T) {
	recvScript, _ := scriptOf(t, false, 0)
	_, toAddr := scriptOf(t, false, 2)
	built, err := BuildSignedTx(SendParams{
		Mnemonic: bip84Mnemonic, Network: Testnet,
		UTXOs:     []UTXO{fakeUTXO(t, 0x01, 200_000, recvScript)},
		ToAddress: toAddr, AmountSat: 100_000, FeeRatePerKB: 1000,
		ReceiveWindow: 5, ChangeWindow: 5,
	})
	if err != nil {
		t.Fatal(err)
	}
	for i, in := range built.Tx.TxIn {
		if len(in.Witness) == 0 || bytes.Equal(in.Witness[0], []byte{}) {
			t.Fatalf("вход %d без witness-подписи", i)
		}
	}
}

func TestBuildSignedTxRejectsNonPositiveAmount(t *testing.T) {
	for _, tc := range []struct {
		name   string
		amount int64
	}{{"zero", 0}, {"minus one", -1}, {"large negative", -100_000}} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := BuildSignedTx(SendParams{AmountSat: tc.amount}); err == nil {
				t.Fatalf("AmountSat=%d принят", tc.amount)
			}
		})
	}
}

func TestBuildSignedTxRejectsUnknownNetworkAndMnemonic(t *testing.T) {
	_, toAddr := scriptOf(t, false, 3)
	recvScript, _ := scriptOf(t, false, 0)
	utxos := []UTXO{fakeUTXO(t, 1, 100_000, recvScript)}

	if _, err := BuildSignedTx(SendParams{
		Mnemonic: bip84Mnemonic, Network: Network("regtest"), UTXOs: utxos,
		ToAddress: toAddr, AmountSat: 50_000,
	}); err == nil {
		t.Fatal("неизвестная сеть принята")
	}
	if _, err := BuildSignedTx(SendParams{
		Mnemonic: "not a mnemonic", Network: Testnet, UTXOs: utxos,
		ToAddress: toAddr, AmountSat: 50_000,
	}); !errors.Is(err, ErrInvalidMnemonic) {
		t.Fatalf("невалидная мнемоника: err=%v, want ErrInvalidMnemonic", err)
	}
}

func TestBuildSignedTxRejectsInputOutsideDerivationWindow(t *testing.T) {
	recvScript, _ := scriptOf(t, false, 7)
	_, toAddr := scriptOf(t, false, 3)
	_, err := BuildSignedTx(SendParams{
		Mnemonic: bip84Mnemonic, Network: Testnet,
		UTXOs:     []UTXO{fakeUTXO(t, 1, 100_000, recvScript)},
		ToAddress: toAddr, AmountSat: 50_000,
		// Окно [0, 5) намеренно не содержит вход index 7.
		ReceiveWindow: 5, ChangeWindow: 5,
	})
	if err == nil {
		t.Fatal("вход вне HD-окна подписан неизвестным ключом")
	}
}

func TestBuildSignedTxRejectsMalformedUTXOs(t *testing.T) {
	recvScript, _ := scriptOf(t, false, 0)
	_, toAddr := scriptOf(t, false, 3)
	valid := fakeUTXO(t, 1, 100_000, recvScript)
	cases := []struct {
		name  string
		utxos []UTXO
	}{
		{"zero value", []UTXO{fakeUTXO(t, 1, 0, recvScript)}},
		{"negative value", []UTXO{fakeUTXO(t, 1, -1, recvScript)}},
		{"missing script", []UTXO{fakeUTXO(t, 1, 100_000, nil)}},
		{"duplicate outpoint", []UTXO{valid, valid}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := BuildSignedTx(SendParams{
				Mnemonic: bip84Mnemonic, Network: Testnet, UTXOs: tc.utxos,
				ToAddress: toAddr, AmountSat: 50_000,
				ReceiveWindow: 5, ChangeWindow: 5,
			}); err == nil {
				t.Fatal("повреждённый набор UTXO принят")
			}
		})
	}
}
