package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"

	"foxhole/internal/contour"
	"foxhole/internal/wallet/btc"
)

// testnetScript возвращает P2WPKH-скрипт адреса приёма/change index из walletTestMnemonic.
func testnetScript(t *testing.T, change bool, index uint32) ([]byte, string) {
	t.Helper()
	xpub, err := btc.AccountXPub(walletTestMnemonic, btc.Testnet)
	if err != nil {
		t.Fatal(err)
	}
	addr, err := btc.Address(xpub, btc.Testnet, change, index)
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

var tbAddrRe = regexp.MustCompile(`tb1[a-z0-9]{20,}`)

const walletTestMnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

// setupWalletSession поднимает сервер (с опциональной chain-фабрикой), создаёт контур и логинится.
func setupWalletSession(t *testing.T, factory WalletChainFactory) (*httptest.Server, *http.Client) {
	return setupWalletServer(t, Config{WalletChainFactory: factory})
}

// setupWalletSessionXMR — сессия с настроенным monero-wallet-rpc (moneroAddr).
func setupWalletSessionXMR(t *testing.T, moneroAddr string) (*httptest.Server, *http.Client) {
	return setupWalletServer(t, Config{MoneroRPCAddr: moneroAddr})
}

func setupWalletServer(t *testing.T, cfg Config) (*httptest.Server, *http.Client) {
	_, ts, cl, _ := setupWalletServerState(t, cfg)
	return ts, cl
}

func setupWalletServerState(t *testing.T, cfg Config) (*Server, *httptest.Server, *http.Client, *contour.Contour) {
	t.Helper()
	c := contour.New(t.TempDir())
	c.Params = testKDF
	clk := &clock{t: time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)}
	cfg.Contour = c
	cfg.IdleTimeout = 15 * time.Minute
	cfg.Now = clk.now
	s := NewServer(cfg)
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	t.Cleanup(s.Lock) // остановить chain-клиент кошелька до удаления t.TempDir
	cl := newClient(t)
	doSetup(t, cl, ts.URL, "login-pass", "duress-pass")
	doLogin(t, cl, ts.URL, "login-pass")
	return s, ts, cl, c
}

func mustGetW(t *testing.T, cl *http.Client, url string) *http.Response {
	t.Helper()
	resp, err := cl.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

// mockMoneroRPC поднимает мок monero-wallet-rpc с фиксированными ответами.
func mockMoneroRPC(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Method string `json:"method"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		var result any = map[string]any{}
		switch req.Method {
		case "get_balance":
			result = map[string]any{"balance": uint64(2_500_000_000_000), "unlocked_balance": uint64(2_000_000_000_000)}
		case "get_address":
			result = map[string]any{"address": "5primaryXMRaddress"}
		case "create_address":
			result = map[string]any{"address": "8freshsubaddress"}
		case "validate_address":
			result = map[string]any{"valid": true}
		case "query_key":
			result = map[string]any{"key": "sequence atlas unveil summon pebbles tuesday beer rudely snake rockets different fuselage woven tagged bested dented vegan hover rapid fawns obvious muppet randomly seasons monsoon"}
		case "get_transfers":
			result = map[string]any{"in": []map[string]any{{"txid": "xmrhist1", "amount": uint64(2_500_000_000_000), "confirmations": 12}}}
		case "transfer":
			result = map[string]any{"tx_hash": "xmrtxhash", "amount": uint64(500_000_000_000), "fee": uint64(30_000_000)}
		}
		json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": "0", "result": result})
	}))
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "http://")
}

// TestWalletOverviewLists — /wallet показывает обзор с карточками обоих кошельков (не смешивает
// их на одной странице): BTC «не настроен», XMR «недоступен» без monero-rpc.
func TestWalletOverviewLists(t *testing.T) {
	ts, cl := setupWalletSession(t, nil)
	page := body(t, mustGetW(t, cl, ts.URL+"/wallet"))
	if !strings.Contains(page, "Bitcoin") || !strings.Contains(page, "Monero") {
		t.Fatalf("обзор не перечислил оба кошелька: %s", page)
	}
	if !strings.Contains(page, "monero-wallet-rpc") {
		t.Fatal("нет сообщения о недоступности XMR")
	}
	// на обзоре нет форм создания (создание — на отдельной странице)
	if strings.Contains(page, "Создать или импортировать") {
		t.Fatal("форма создания не должна быть на обзоре")
	}
}

// TestWalletBTCSetupGenerate — отдельная страница setup генерирует кошелёк, показывает сид один
// раз и валидный testnet-адрес; повторный заход на /wallet/btc сид не показывает.
func TestWalletBTCSetupGenerate(t *testing.T) {
	ts, cl := setupWalletSession(t, nil)

	// /wallet/btc без кошелька → редирект на setup; форма создания — на отдельной странице
	if b := body(t, mustGetW(t, cl, ts.URL+"/wallet/btc/setup")); !strings.Contains(b, "Создать или импортировать") {
		t.Fatalf("ожидалась форма создания на /wallet/btc/setup: %s", b)
	}

	csrf := grabCSRF(t, cl, ts.URL)
	resp, err := cl.PostForm(ts.URL+"/wallet/btc/setup", url.Values{
		"csrf": {csrf}, "network": {"testnet"}, "mnemonic": {""},
	})
	if err != nil {
		t.Fatal(err)
	}
	page := body(t, resp)
	if !strings.Contains(page, "Запишите сид-фразу офлайн") {
		t.Fatal("сгенерированный сид не показан для бэкапа")
	}
	if !tbAddrRe.MatchString(page) {
		t.Fatal("не показан testnet-адрес приёма после setup")
	}
	// повторный заход: сид больше НЕ показывается
	if b := body(t, mustGetW(t, cl, ts.URL+"/wallet/btc")); strings.Contains(b, "Запишите сид-фразу офлайн") {
		t.Fatal("сид показан повторно на детальной странице — должен только один раз")
	}
}

// TestWalletBTCImportAndFreshAddress — импорт известной мнемоники даёт BIP84-адрес; «новый адрес»
// выдаёт другой адрес.
func TestWalletBTCImportAndFreshAddress(t *testing.T) {
	ts, cl := setupWalletSession(t, nil)
	csrf := grabCSRF(t, cl, ts.URL)

	resp, err := cl.PostForm(ts.URL+"/wallet/btc/setup", url.Values{
		"csrf": {csrf}, "network": {"testnet"}, "mnemonic": {walletTestMnemonic},
	})
	if err != nil {
		t.Fatal(err)
	}
	page := body(t, resp)
	const wantFirst = "tb1q6rz28mcfaxtmd6v789l9rrlrusdprr9pqcpvkl"
	if !strings.Contains(page, wantFirst) {
		t.Fatalf("импорт не дал ожидаемый BIP84-адрес %s", wantFirst)
	}
	if strings.Contains(page, "Запишите сид-фразу офлайн") {
		t.Fatal("при импорте своей фразы сид не должен показываться")
	}

	first := tbAddrRe.FindString(page)
	resp, err = cl.PostForm(ts.URL+"/wallet/btc/receive", url.Values{"csrf": {csrf}})
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("/wallet/btc/receive: status %d", resp.StatusCode)
	}
	resp.Body.Close()

	if next := tbAddrRe.FindString(body(t, mustGetW(t, cl, ts.URL+"/wallet/btc"))); next == first {
		t.Fatalf("адрес приёма не сменился после «Новый адрес»: %s", next)
	}
}

// TestWalletBTCSeedReauth — повторный показ сида требует пароль входа: неверный → отказ, верный →
// сид показан.
func TestWalletBTCSeedReauth(t *testing.T) {
	ts, cl := setupWalletSession(t, nil)
	csrf := grabCSRF(t, cl, ts.URL)
	if _, err := cl.PostForm(ts.URL+"/wallet/btc/setup", url.Values{
		"csrf": {csrf}, "network": {"testnet"}, "mnemonic": {walletTestMnemonic},
	}); err != nil {
		t.Fatal(err)
	}

	// форма re-auth
	if b := body(t, mustGetW(t, cl, ts.URL+"/wallet/btc/seed")); !strings.Contains(b, "Пароль входа") {
		t.Fatalf("нет формы повторного ввода пароля: %s", b)
	}
	// неверный пароль → отказ, сид не показан
	resp, err := cl.PostForm(ts.URL+"/wallet/btc/seed", url.Values{"csrf": {csrf}, "password": {"wrong"}})
	if err != nil {
		t.Fatal(err)
	}
	if p := body(t, resp); !strings.Contains(p, "неверный пароль") || strings.Contains(p, "abandon abandon") {
		t.Fatalf("неверный пароль не должен раскрывать сид: %s", p)
	}
	// верный пароль → сид показан
	resp, err = cl.PostForm(ts.URL+"/wallet/btc/seed", url.Values{"csrf": {csrf}, "password": {"login-pass"}})
	if err != nil {
		t.Fatal(err)
	}
	if p := body(t, resp); !strings.Contains(p, "abandon abandon abandon") {
		t.Fatalf("верный пароль не раскрыл сид: %s", p)
	}
}

// TestWalletBTCBalanceFromChain — с настроенным (стаб) chain-бэкендом баланс отображается из сатоши.
func TestWalletBTCBalanceFromChain(t *testing.T) {
	factory := func(btc.Network) (btc.Chain, error) {
		return btc.NewStubChain(btc.Balance{Confirmed: 150_000_000}, []btc.Txn{
			{TxID: "abc", AmountSat: 150_000_000, Confirmations: 3},
		}, nil), nil
	}
	ts, cl := setupWalletSession(t, factory)
	csrf := grabCSRF(t, cl, ts.URL)
	if _, err := cl.PostForm(ts.URL+"/wallet/btc/setup", url.Values{
		"csrf": {csrf}, "network": {"testnet"}, "mnemonic": {walletTestMnemonic},
	}); err != nil {
		t.Fatal(err)
	}
	page := body(t, mustGetW(t, cl, ts.URL+"/wallet/btc"))
	if !strings.Contains(page, "1.50000000") {
		t.Fatalf("баланс 1.5 BTC не отображён: %s", page)
	}
	if !strings.Contains(page, "abc") {
		t.Fatal("транзакция истории не отображена")
	}
}

// TestWalletBTCSendFlow — preview показывает подтверждение; confirm броадкастит и возвращает txid.
func TestWalletBTCSendFlow(t *testing.T) {
	recvScript, _ := testnetScript(t, false, 0)
	_, dest := testnetScript(t, false, 7)
	var h chainhash.Hash
	h[0] = 0xAB
	utxo := btc.UTXO{OutPoint: wire.OutPoint{Hash: h, Index: 0}, Value: 500_000, PkScript: recvScript}
	factory := func(btc.Network) (btc.Chain, error) {
		return btc.NewStubChain(btc.Balance{Confirmed: 500_000}, nil, []btc.UTXO{utxo}), nil
	}
	ts, cl := setupWalletSession(t, factory)
	csrf := grabCSRF(t, cl, ts.URL)
	if _, err := cl.PostForm(ts.URL+"/wallet/btc/setup", url.Values{
		"csrf": {csrf}, "network": {"testnet"}, "mnemonic": {walletTestMnemonic},
	}); err != nil {
		t.Fatal(err)
	}

	resp, err := cl.PostForm(ts.URL+"/wallet/btc/send", url.Values{
		"csrf": {csrf}, "to": {dest}, "amount": {"0.001"}, "fee_rate": {"2"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if page := body(t, resp); !strings.Contains(page, "Подтвердите отправку") || !strings.Contains(page, dest) || !strings.Contains(page, "0.00100000") {
		t.Fatalf("нет экрана подтверждения с получателем/суммой: %s", page)
	}

	resp, err = cl.PostForm(ts.URL+"/wallet/btc/send/confirm", url.Values{
		"csrf": {csrf}, "to": {dest}, "amount_sat": {"100000"}, "fee_rate": {"2"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if page := body(t, resp); !strings.Contains(page, "Отправлено. TxID:") {
		t.Fatalf("нет подтверждения отправки с txid: %s", page)
	}
}

// TestWalletBTCSendRejectsBadAddress — отправка на адрес чужой сети отклоняется на preview.
func TestWalletBTCSendRejectsBadAddress(t *testing.T) {
	recvScript, _ := testnetScript(t, false, 0)
	var h chainhash.Hash
	h[0] = 0xCD
	utxo := btc.UTXO{OutPoint: wire.OutPoint{Hash: h, Index: 0}, Value: 500_000, PkScript: recvScript}
	factory := func(btc.Network) (btc.Chain, error) {
		return btc.NewStubChain(btc.Balance{Confirmed: 500_000}, nil, []btc.UTXO{utxo}), nil
	}
	ts, cl := setupWalletSession(t, factory)
	csrf := grabCSRF(t, cl, ts.URL)
	cl.PostForm(ts.URL+"/wallet/btc/setup", url.Values{
		"csrf": {csrf}, "network": {"testnet"}, "mnemonic": {walletTestMnemonic},
	})
	resp, err := cl.PostForm(ts.URL+"/wallet/btc/send", url.Values{
		"csrf": {csrf}, "to": {"bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"}, // mainnet
		"amount": {"0.001"}, "fee_rate": {"2"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if page := body(t, resp); strings.Contains(page, "Подтвердите отправку") {
		t.Fatal("mainnet-адрес принят в testnet-отправке")
	}
}

func TestParseBTCAmountRejectsOverflowAndImpossibleSupply(t *testing.T) {
	for _, input := range []string{"92233720369", "21000000.00000001", "999999999999999999"} {
		if _, err := parseBTCAmount(input); err == nil {
			t.Fatalf("parseBTCAmount(%q) accepted an overflowing/impossible value", input)
		}
	}
	if got, err := parseBTCAmount("21000000"); err != nil || got != maxBTCSupplySat {
		t.Fatalf("maximum supply: got=%d err=%v", got, err)
	}
	if got := feeRatePerKB("9223372036854775807"); got != 10_000_000 {
		t.Fatalf("fee rate was not bounded: %d", got)
	}
}

// TestWalletXMRFlow — настройка XMR через мок-ноду (create показывает сид один раз), баланс/адрес,
// отправка с подтверждением, повторный показ сида за re-auth.
func TestWalletXMRFlow(t *testing.T) {
	ts, cl := setupWalletSessionXMR(t, mockMoneroRPC(t))
	csrf := grabCSRF(t, cl, ts.URL)

	if !strings.Contains(body(t, mustGetW(t, cl, ts.URL+"/wallet/xmr/setup")), "Настроить XMR-кошелёк") {
		t.Fatal("нет формы настройки XMR")
	}
	// create → сид один раз
	resp, err := cl.PostForm(ts.URL+"/wallet/xmr/setup", url.Values{
		"csrf": {csrf}, "network": {"stagenet"}, "wallet_file": {"w"}, "wallet_pass": {"p"}, "mode": {"create"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if setup := body(t, resp); !strings.Contains(setup, "Запишите сид-фразу Monero") || !strings.Contains(setup, "sequence atlas unveil") {
		t.Fatalf("сид Monero не показан один раз после создания: %s", setup)
	}
	// детальная страница: сид не повторяется, есть баланс/адрес
	page := body(t, mustGetW(t, cl, ts.URL+"/wallet/xmr"))
	if strings.Contains(page, "Запишите сид-фразу Monero") {
		t.Fatal("сид Monero показан повторно на детальной странице")
	}
	if !strings.Contains(page, "2.000000000000") || !strings.Contains(page, "5primaryXMRaddress") {
		t.Fatalf("XMR баланс/адрес не отображены: %s", page)
	}

	// preview → confirm
	resp, err = cl.PostForm(ts.URL+"/wallet/xmr/send", url.Values{"csrf": {csrf}, "to": {"8recipientaddress"}, "amount": {"0.5"}})
	if err != nil {
		t.Fatal(err)
	}
	if p := body(t, resp); !strings.Contains(p, "Подтвердите отправку XMR") || !strings.Contains(p, "0.500000000000") {
		t.Fatalf("нет подтверждения XMR-отправки: %s", p)
	}
	resp, err = cl.PostForm(ts.URL+"/wallet/xmr/send/confirm", url.Values{"csrf": {csrf}, "to": {"8recipientaddress"}, "amount_pico": {"500000000000"}})
	if err != nil {
		t.Fatal(err)
	}
	if p := body(t, resp); !strings.Contains(p, "xmrtxhash") {
		t.Fatalf("нет txid после XMR-отправки: %s", p)
	}

	// повторный показ сида за re-auth
	resp, err = cl.PostForm(ts.URL+"/wallet/xmr/seed", url.Values{"csrf": {csrf}, "password": {"login-pass"}})
	if err != nil {
		t.Fatal(err)
	}
	if p := body(t, resp); !strings.Contains(p, "sequence atlas unveil") {
		t.Fatalf("re-auth не раскрыл XMR-сид: %s", p)
	}
}

// TestWalletXMRDisabled — без monero-rpc обзор сообщает о недоступности.
func TestWalletXMRDisabled(t *testing.T) {
	ts, cl := setupWalletSession(t, nil)
	if !strings.Contains(body(t, mustGetW(t, cl, ts.URL+"/wallet")), "monero-wallet-rpc") {
		t.Fatal("ожидалось сообщение о недоступности XMR")
	}
}

func TestXMRSetupClosesWalletWhenStoreCommitFails(t *testing.T) {
	var opened, closed atomic.Int32
	rpcServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Method string `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		switch req.Method {
		case "open_wallet":
			opened.Add(1)
		case "close_wallet":
			closed.Add(1)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": "0", "result": map[string]any{}})
	}))
	defer rpcServer.Close()

	_, ts, cl, c := setupWalletServerState(t, Config{MoneroRPCAddr: strings.TrimPrefix(rpcServer.URL, "http://")})
	csrf := grabCSRF(t, cl, ts.URL)
	moved := c.Dir + ".moved"
	if err := os.Rename(c.Dir, moved); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Rename(moved, c.Dir) })
	resp, err := cl.PostForm(ts.URL+"/wallet/xmr/setup", url.Values{
		"csrf": {csrf}, "network": {"stagenet"}, "wallet_file": {"w"}, "wallet_pass": {"p"}, "mode": {"open"},
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = body(t, resp)
	if err := os.Rename(moved, c.Dir); err != nil {
		t.Fatal(err)
	}
	if opened.Load() != 1 || closed.Load() != 1 {
		t.Fatalf("open=%d close=%d, wallet must close after failed commit", opened.Load(), closed.Load())
	}
}

func TestLockCancelsInFlightXMRRPCBeforeDestroyingSession(t *testing.T) {
	var block atomic.Bool
	started := make(chan struct{})
	var once sync.Once
	rpcServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Method string `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.Method == "get_balance" && block.Load() {
			once.Do(func() { close(started) })
			<-r.Context().Done()
			return
		}
		result := map[string]any{}
		if req.Method == "get_balance" {
			result = map[string]any{"balance": uint64(1), "unlocked_balance": uint64(1)}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": "0", "result": result})
	}))
	defer rpcServer.Close()

	s, ts, cl, _ := setupWalletServerState(t, Config{MoneroRPCAddr: strings.TrimPrefix(rpcServer.URL, "http://")})
	csrf := grabCSRF(t, cl, ts.URL)
	resp, err := cl.PostForm(ts.URL+"/wallet/xmr/setup", url.Values{
		"csrf": {csrf}, "network": {"stagenet"}, "wallet_file": {"w"}, "wallet_pass": {"p"}, "mode": {"open"},
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = body(t, resp)

	block.Store(true)
	requestDone := make(chan struct{})
	go func() {
		resp, _ := cl.Get(ts.URL + "/wallet/xmr")
		if resp != nil {
			resp.Body.Close()
		}
		close(requestDone)
	}()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("XMR RPC did not start")
	}
	locked := make(chan struct{})
	go func() { s.Lock(); close(locked) }()
	select {
	case <-locked:
	case <-time.After(2 * time.Second):
		t.Fatal("Lock waited for the 60s HTTP timeout instead of cancelling RPC")
	}
	select {
	case <-requestDone:
	case <-time.After(2 * time.Second):
		t.Fatal("cancelled wallet request did not exit")
	}
}
