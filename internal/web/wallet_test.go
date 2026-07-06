package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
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
	t.Helper()
	c := contour.New(t.TempDir())
	c.Params = testKDF
	clk := &clock{t: time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)}
	s := NewServer(Config{Contour: c, IdleTimeout: 15 * time.Minute, Now: clk.now, WalletChainFactory: factory})
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	t.Cleanup(s.Lock) // остановить chain-клиент кошелька до удаления t.TempDir
	cl := newClient(t)
	doSetup(t, cl, ts.URL, "login-pass", "duress-pass")
	doLogin(t, cl, ts.URL, "login-pass")
	return ts, cl
}

// setupWalletSessionXMR — сессия с настроенным monero-wallet-rpc (moneroAddr) и без BTC-бэкенда.
func setupWalletSessionXMR(t *testing.T, moneroAddr string) (*httptest.Server, *http.Client) {
	t.Helper()
	c := contour.New(t.TempDir())
	c.Params = testKDF
	clk := &clock{t: time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)}
	s := NewServer(Config{Contour: c, IdleTimeout: 15 * time.Minute, Now: clk.now, MoneroRPCAddr: moneroAddr})
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	t.Cleanup(s.Lock)
	cl := newClient(t)
	doSetup(t, cl, ts.URL, "login-pass", "duress-pass")
	doLogin(t, cl, ts.URL, "login-pass")
	return ts, cl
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

// TestWalletXMRFlow — настройка XMR через мок-ноду, отображение баланса/адреса, отправка с
// подтверждением. Проверяет целочисленный формат (2.000000000000 из piconero).
func TestWalletXMRFlow(t *testing.T) {
	ts, cl := setupWalletSessionXMR(t, mockMoneroRPC(t))
	csrf := walletCSRF(t, cl, ts.URL)

	// секция XMR предлагает настройку
	if !strings.Contains(body(t, mustGetW(t, cl, ts.URL+"/wallet")), "Настроить XMR-кошелёк") {
		t.Fatal("нет формы настройки XMR")
	}
	// настройка (create) — ответ должен один раз показать 25-словный сид Monero для бэкапа
	resp, err := cl.PostForm(ts.URL+"/wallet/xmr/setup", url.Values{
		"csrf": {csrf}, "network": {"stagenet"}, "wallet_file": {"w"}, "wallet_pass": {"p"}, "mode": {"create"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if setup := body(t, resp); !strings.Contains(setup, "Запишите сид-фразу Monero") || !strings.Contains(setup, "sequence atlas unveil") {
		t.Fatalf("сид Monero не показан один раз после создания: %s", setup)
	}
	// повторный заход: сид больше НЕ показывается
	if again := body(t, mustGetW(t, cl, ts.URL+"/wallet")); strings.Contains(again, "Запишите сид-фразу Monero") {
		t.Fatal("сид Monero показан повторно — должен показываться только один раз")
	}
	page := body(t, mustGetW(t, cl, ts.URL+"/wallet"))
	if !strings.Contains(page, "2.000000000000") {
		t.Fatalf("XMR-баланс не отображён (2 XMR из piconero): %s", page)
	}
	if !strings.Contains(page, "5primaryXMRaddress") {
		t.Fatal("XMR-адрес приёма не отображён")
	}

	// preview отправки
	resp, err = cl.PostForm(ts.URL+"/wallet/xmr/send", url.Values{
		"csrf": {csrf}, "to": {"8recipientaddress"}, "amount": {"0.5"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if p := body(t, resp); !strings.Contains(p, "Подтвердите отправку XMR") || !strings.Contains(p, "0.500000000000") {
		t.Fatalf("нет подтверждения XMR-отправки: %s", p)
	}

	// confirm отправки
	resp, err = cl.PostForm(ts.URL+"/wallet/xmr/send/confirm", url.Values{
		"csrf": {csrf}, "to": {"8recipientaddress"}, "amount_pico": {"500000000000"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if p := body(t, resp); !strings.Contains(p, "xmrtxhash") {
		t.Fatalf("нет txid после XMR-отправки: %s", p)
	}
}

// TestWalletXMRDisabled — без monero-rpc секция сообщает о недоступности.
func TestWalletXMRDisabled(t *testing.T) {
	ts, cl := setupWalletSession(t, nil) // без MoneroRPCAddr
	if !strings.Contains(body(t, mustGetW(t, cl, ts.URL+"/wallet")), "monero-wallet-rpc не настроен") {
		t.Fatal("ожидалось сообщение о недоступности XMR")
	}
}

func mustGetW(t *testing.T, cl *http.Client, url string) *http.Response {
	t.Helper()
	resp, err := cl.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func walletCSRF(t *testing.T, cl *http.Client, base string) string {
	t.Helper()
	resp, err := cl.Get(base + "/wallet")
	if err != nil {
		t.Fatal(err)
	}
	m := csrfRe.FindStringSubmatch(body(t, resp))
	if m == nil {
		t.Fatal("csrf-токен не найден на /wallet")
	}
	return m[1]
}

// TestWalletSetupGenerate — /wallet без кошелька показывает форму; setup генерирует кошелёк,
// показывает сид один раз и валидный testnet-адрес приёма.
func TestWalletSetupGenerate(t *testing.T) {
	ts, cl := setupWalletSession(t, nil)

	resp, _ := cl.Get(ts.URL + "/wallet")
	if b := body(t, resp); !strings.Contains(b, "Создать или импортировать") {
		t.Fatalf("ожидалась форма создания кошелька, got: %s", b)
	}

	csrf := walletCSRF(t, cl, ts.URL)
	resp, err := cl.PostForm(ts.URL+"/wallet/setup", url.Values{
		"csrf": {csrf}, "network": {"testnet"}, "mnemonic": {""},
	})
	if err != nil {
		t.Fatal(err)
	}
	page := body(t, resp)
	// сид показан один раз (12 слов) + предупреждение
	if !strings.Contains(page, "Запишите сид-фразу офлайн") {
		t.Fatal("сгенерированный сид не показан для бэкапа")
	}
	if !tbAddrRe.MatchString(page) {
		t.Fatal("не показан testnet-адрес приёма после setup")
	}

	// повторный заход на /wallet: сид больше НЕ показывается
	resp, _ = cl.Get(ts.URL + "/wallet")
	if b := body(t, resp); strings.Contains(b, "Запишите сид-фразу офлайн") {
		t.Fatal("сид показан повторно — должен показываться только один раз")
	}
}

// TestWalletImportAndFreshAddress — импорт известной мнемоники даёт BIP84-адрес; «новый адрес»
// выдаёт другой адрес (защита от reuse).
func TestWalletImportAndFreshAddress(t *testing.T) {
	ts, cl := setupWalletSession(t, nil)
	csrf := walletCSRF(t, cl, ts.URL)

	resp, err := cl.PostForm(ts.URL+"/wallet/setup", url.Values{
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
	resp, err = cl.PostForm(ts.URL+"/wallet/receive", url.Values{"csrf": {csrf}})
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("/wallet/receive: status %d", resp.StatusCode)
	}
	resp.Body.Close()

	resp, _ = cl.Get(ts.URL + "/wallet")
	if next := tbAddrRe.FindString(body(t, resp)); next == first {
		t.Fatalf("адрес приёма не сменился после «Новый адрес»: %s", next)
	}
}

// TestWalletBalanceFromChain — с настроенным (стаб) chain-бэкендом баланс отображается из сатоши.
func TestWalletBalanceFromChain(t *testing.T) {
	factory := func(btc.Network) (btc.Chain, error) {
		return btc.NewStubChain(btc.Balance{Confirmed: 150_000_000}, []btc.Txn{
			{TxID: "abc", AmountSat: 150_000_000, Confirmations: 3},
		}, nil), nil
	}
	ts, cl := setupWalletSession(t, factory)
	csrf := walletCSRF(t, cl, ts.URL)
	if _, err := cl.PostForm(ts.URL+"/wallet/setup", url.Values{
		"csrf": {csrf}, "network": {"testnet"}, "mnemonic": {walletTestMnemonic},
	}); err != nil {
		t.Fatal(err)
	}

	resp, _ := cl.Get(ts.URL + "/wallet")
	page := body(t, resp)
	if !strings.Contains(page, "1.50000000") {
		t.Fatalf("баланс 1.5 BTC не отображён (из 150000000 сат): %s", page)
	}
	if !strings.Contains(page, "abc") {
		t.Fatal("транзакция истории не отображена")
	}
}

// TestWalletSendFlow — полный путь отправки через стаб-бэкенд: preview показывает подтверждение
// с получателем/суммой/комиссией; confirm броадкастит и возвращает txid.
func TestWalletSendFlow(t *testing.T) {
	recvScript, _ := testnetScript(t, false, 0) // адрес приёма 0 нашего кошелька
	_, dest := testnetScript(t, false, 7)       // валидный testnet-адрес получателя
	var h chainhash.Hash
	h[0] = 0xAB
	utxo := btc.UTXO{OutPoint: wire.OutPoint{Hash: h, Index: 0}, Value: 500_000, PkScript: recvScript}
	factory := func(btc.Network) (btc.Chain, error) {
		return btc.NewStubChain(btc.Balance{Confirmed: 500_000}, nil, []btc.UTXO{utxo}), nil
	}
	ts, cl := setupWalletSession(t, factory)
	csrf := walletCSRF(t, cl, ts.URL)
	if _, err := cl.PostForm(ts.URL+"/wallet/setup", url.Values{
		"csrf": {csrf}, "network": {"testnet"}, "mnemonic": {walletTestMnemonic},
	}); err != nil {
		t.Fatal(err)
	}

	// preview → экран подтверждения
	resp, err := cl.PostForm(ts.URL+"/wallet/send", url.Values{
		"csrf": {csrf}, "to": {dest}, "amount": {"0.001"}, "fee_rate": {"2"},
	})
	if err != nil {
		t.Fatal(err)
	}
	page := body(t, resp)
	if !strings.Contains(page, "Подтвердите отправку") {
		t.Fatalf("нет экрана подтверждения: %s", page)
	}
	if !strings.Contains(page, dest) || !strings.Contains(page, "0.00100000") {
		t.Fatalf("подтверждение без получателя/суммы: %s", page)
	}

	// confirm → броадкаст, успех с txid
	resp, err = cl.PostForm(ts.URL+"/wallet/send/confirm", url.Values{
		"csrf": {csrf}, "to": {dest}, "amount_sat": {"100000"}, "fee_rate": {"2"},
	})
	if err != nil {
		t.Fatal(err)
	}
	page = body(t, resp)
	if !strings.Contains(page, "Отправлено. TxID:") {
		t.Fatalf("нет подтверждения отправки с txid: %s", page)
	}
}

// TestWalletSendRejectsBadAddress — отправка на адрес чужой сети отклоняется на preview.
func TestWalletSendRejectsBadAddress(t *testing.T) {
	recvScript, _ := testnetScript(t, false, 0)
	var h chainhash.Hash
	h[0] = 0xCD
	utxo := btc.UTXO{OutPoint: wire.OutPoint{Hash: h, Index: 0}, Value: 500_000, PkScript: recvScript}
	factory := func(btc.Network) (btc.Chain, error) {
		return btc.NewStubChain(btc.Balance{Confirmed: 500_000}, nil, []btc.UTXO{utxo}), nil
	}
	ts, cl := setupWalletSession(t, factory)
	csrf := walletCSRF(t, cl, ts.URL)
	cl.PostForm(ts.URL+"/wallet/setup", url.Values{
		"csrf": {csrf}, "network": {"testnet"}, "mnemonic": {walletTestMnemonic},
	})
	resp, err := cl.PostForm(ts.URL+"/wallet/send", url.Values{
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
