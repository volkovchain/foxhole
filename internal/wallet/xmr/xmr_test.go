package xmr

import (
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// --- amount ---

func TestFormatParseXMR(t *testing.T) {
	cases := []struct {
		pico uint64
		str  string
	}{
		{0, "0.000000000000"},
		{PicoPerXMR, "1.000000000000"},
		{500_000_000_000, "0.500000000000"},
		{1_234_567_890_123, "1.234567890123"},
	}
	for _, c := range cases {
		if got := FormatXMR(c.pico); got != c.str {
			t.Errorf("FormatXMR(%d)=%s, want %s", c.pico, got, c.str)
		}
	}
	// round-trip
	for _, s := range []string{"0.5", "1", "2.000000000001", "0.000000000001"} {
		p, err := ParseXMR(s)
		if err != nil {
			t.Fatalf("ParseXMR(%q): %v", s, err)
		}
		if back, _ := ParseXMR(FormatXMR(p)); back != p {
			t.Errorf("round-trip %q: %d != %d", s, back, p)
		}
	}
}

func TestParseXMRErrors(t *testing.T) {
	for _, s := range []string{
		"", "0", "0.0", "-1", "abc", "1.0000000000001", // 13 знаков
		"1.nope", "18446744073709551615.999999999999",
	} {
		if _, err := ParseXMR(s); err == nil {
			t.Errorf("ParseXMR(%q) должно быть ошибкой", s)
		}
	}
	if got := FormatXMR(math.MaxUint64); got != "18446744.073709551615" {
		t.Fatalf("FormatXMR(MaxUint64)=%q", got)
	}
}

// --- RPC-клиент против мок-сервера ---

// mockRPC — минимальный monero-wallet-rpc: возвращает result по методу.
func mockRPC(t *testing.T, handler func(method string, params json.RawMessage) any) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		result := handler(req.Method, req.Params)
		json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": "0", "result": result})
	}))
	t.Cleanup(srv.Close)
	return srv
}

func clientFor(srv *httptest.Server) *Client {
	addr := strings.TrimPrefix(srv.URL, "http://")
	return NewClient(addr, "", "")
}

func TestGetBalanceLargeValuePrecision(t *testing.T) {
	// значение > 2^53 — проверяем, что не теряется точность (uint64, не float).
	const big uint64 = 9_000_000_000_000_000_007
	srv := mockRPC(t, func(method string, _ json.RawMessage) any {
		if method != "get_balance" {
			t.Errorf("метод = %s", method)
		}
		return map[string]any{"balance": big, "unlocked_balance": big - 1}
	})
	bal, err := clientFor(srv).GetBalance()
	if err != nil {
		t.Fatal(err)
	}
	if bal.Total != big || bal.Unlocked != big-1 {
		t.Fatalf("баланс потерял точность: %d/%d, want %d/%d", bal.Total, bal.Unlocked, big, big-1)
	}
}

func TestOpenWalletParams(t *testing.T) {
	var gotFile, gotPass string
	srv := mockRPC(t, func(method string, params json.RawMessage) any {
		if method == "open_wallet" {
			var p struct{ Filename, Password string }
			json.Unmarshal(params, &p)
			gotFile, gotPass = p.Filename, p.Password
		}
		return map[string]any{}
	})
	if err := clientFor(srv).OpenWallet("mywallet", "secret-pass"); err != nil {
		t.Fatal(err)
	}
	if gotFile != "mywallet" || gotPass != "secret-pass" {
		t.Fatalf("open_wallet params: file=%q pass=%q", gotFile, gotPass)
	}
}

func TestGetTransfersMapping(t *testing.T) {
	srv := mockRPC(t, func(method string, _ json.RawMessage) any {
		return map[string]any{
			"in":  []map[string]any{{"txid": "aa", "amount": uint64(500_000_000_000), "confirmations": 10, "timestamp": 1700000000}},
			"out": []map[string]any{{"txid": "bb", "amount": uint64(200_000_000_000), "fee": uint64(30_000_000), "confirmations": 5}},
		}
	})
	tr, err := clientFor(srv).GetTransfers()
	if err != nil {
		t.Fatal(err)
	}
	if len(tr) != 2 {
		t.Fatalf("ожидалось 2 перевода, got %d", len(tr))
	}
	var in, out *Transfer
	for i := range tr {
		if tr[i].Incoming {
			in = &tr[i]
		} else {
			out = &tr[i]
		}
	}
	if in == nil || in.AmountPico != 500_000_000_000 || in.Confirmations != 10 {
		t.Fatalf("входящий распарсен неверно: %+v", in)
	}
	if out == nil || out.AmountPico != 200_000_000_000 || out.FeePico != 30_000_000 {
		t.Fatalf("исходящий распарсен неверно: %+v", out)
	}
}

func TestTransfer(t *testing.T) {
	var gotAddr string
	var gotAmount uint64
	srv := mockRPC(t, func(method string, params json.RawMessage) any {
		if method == "transfer" {
			var p struct {
				Destinations []struct {
					Amount  uint64 `json:"amount"`
					Address string `json:"address"`
				} `json:"destinations"`
			}
			json.Unmarshal(params, &p)
			if len(p.Destinations) == 1 {
				gotAddr = p.Destinations[0].Address
				gotAmount = p.Destinations[0].Amount
			}
		}
		return map[string]any{"tx_hash": "deadbeef", "amount": uint64(500_000_000_000), "fee": uint64(12_000_000)}
	})
	res, err := clientFor(srv).Transfer("4Addr...", 500_000_000_000, 0)
	if err != nil {
		t.Fatal(err)
	}
	if gotAddr != "4Addr..." || gotAmount != 500_000_000_000 {
		t.Fatalf("transfer params: addr=%q amount=%d", gotAddr, gotAmount)
	}
	if res.TxHash != "deadbeef" || res.FeePico != 12_000_000 {
		t.Fatalf("transfer result: %+v", res)
	}
}

func TestRPCError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": -13, "message": "no wallet file"}})
	}))
	t.Cleanup(srv.Close)
	_, err := clientFor(srv).GetBalance()
	if err == nil || !strings.Contains(err.Error(), "no wallet file") {
		t.Fatalf("ожидалась RPC-ошибка, got %v", err)
	}
}

// TestDigestAuth — клиент проходит HTTP-digest-челлендж monero-wallet-rpc.
func TestDigestAuth(t *testing.T) {
	const user, pass, realm, nonce = "rpcuser", "rpcpass", "monero-rpc", "abc123"
	authenticated := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ah := r.Header.Get("Authorization")
		if ah == "" {
			w.Header().Set("WWW-Authenticate", `Digest realm="`+realm+`", nonce="`+nonce+`", qop="auth", algorithm=MD5`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		// проверяем response-хэш
		p := parseChallenge(strings.TrimPrefix(ah, "Digest "))
		ha1 := md5hex(user + ":" + realm + ":" + pass)
		ha2 := md5hex("POST:/json_rpc")
		want := md5hex(strings.Join([]string{ha1, nonce, p["nc"], p["cnonce"], "auth", ha2}, ":"))
		if p["response"] != want {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		authenticated = true
		json.NewEncoder(w).Encode(map[string]any{"result": map[string]any{"balance": uint64(0), "unlocked_balance": uint64(0)}})
	}))
	t.Cleanup(srv.Close)

	c := NewClient(strings.TrimPrefix(srv.URL, "http://"), user, pass)
	if _, err := c.GetBalance(); err != nil {
		t.Fatalf("digest-auth: %v", err)
	}
	if !authenticated {
		t.Fatal("сервер не подтвердил корректный digest-ответ")
	}
}

func TestTypedRPCMethodsAndParameters(t *testing.T) {
	type call struct {
		method string
		params json.RawMessage
	}
	var calls []call
	srv := mockRPC(t, func(method string, params json.RawMessage) any {
		calls = append(calls, call{method: method, params: append(json.RawMessage(nil), params...)})
		switch method {
		case "query_key":
			return map[string]any{"key": "seed words"}
		case "get_address", "create_address":
			return map[string]any{"address": "5Address"}
		case "validate_address":
			return map[string]any{"valid": true}
		default:
			return map[string]any{}
		}
	})
	c := clientFor(srv)

	if err := c.CreateWallet("wallet", "pass", ""); err != nil {
		t.Fatal(err)
	}
	if key, err := c.QueryKey("mnemonic"); err != nil || key != "seed words" {
		t.Fatalf("QueryKey=%q err=%v", key, err)
	}
	if err := c.CloseWallet(); err != nil {
		t.Fatal(err)
	}
	if addr, err := c.GetAddress(); err != nil || addr != "5Address" {
		t.Fatalf("GetAddress=%q err=%v", addr, err)
	}
	if addr, err := c.CreateAddress("fresh"); err != nil || addr != "5Address" {
		t.Fatalf("CreateAddress=%q err=%v", addr, err)
	}
	if valid, err := c.ValidateAddress("5Address"); err != nil || !valid {
		t.Fatalf("ValidateAddress=%v err=%v", valid, err)
	}

	wantMethods := []string{"create_wallet", "query_key", "close_wallet", "get_address", "create_address", "validate_address"}
	if len(calls) != len(wantMethods) {
		t.Fatalf("calls=%d, want %d", len(calls), len(wantMethods))
	}
	for i, want := range wantMethods {
		if calls[i].method != want {
			t.Fatalf("call[%d]=%q, want %q", i, calls[i].method, want)
		}
	}
	var create struct {
		Filename string `json:"filename"`
		Password string `json:"password"`
		Language string `json:"language"`
	}
	if err := json.Unmarshal(calls[0].params, &create); err != nil {
		t.Fatal(err)
	}
	if create.Filename != "wallet" || create.Password != "pass" || create.Language != "English" {
		t.Fatalf("create_wallet params=%+v", create)
	}
	var subaddress struct {
		AccountIndex uint   `json:"account_index"`
		Label        string `json:"label"`
	}
	if err := json.Unmarshal(calls[4].params, &subaddress); err != nil {
		t.Fatal(err)
	}
	if subaddress.AccountIndex != 0 || subaddress.Label != "fresh" {
		t.Fatalf("create_address params=%+v", subaddress)
	}
}

func TestRPCHTTPAndProtocolFailures(t *testing.T) {
	tests := []struct {
		name    string
		handler http.Handler
		want    string
	}{
		{
			name: "non-200",
			handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusTeapot)
			}),
			want: "HTTP 418",
		},
		{
			name: "malformed envelope",
			handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(`{"result":`))
			}),
			want: "unexpected EOF",
		},
		{
			name: "malformed result",
			handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(`{"result":"not-an-object"}`))
			}),
			want: "cannot unmarshal",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(tc.handler)
			t.Cleanup(srv.Close)
			_, err := clientFor(srv).GetBalance()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err=%v, want substring %q", err, tc.want)
			}
		})
	}

	t.Run("request construction", func(t *testing.T) {
		_, err := NewClient("%", "", "").GetBalance()
		if err == nil {
			t.Fatal("некорректный endpoint принят")
		}
	})

	t.Run("request marshal", func(t *testing.T) {
		c := NewClient("127.0.0.1:1", "", "")
		if err := c.call("bad", make(chan int), nil); err == nil {
			t.Fatal("несериализуемые params приняты")
		}
	})
}

func TestDigestAuthFailuresAndLegacyChallenge(t *testing.T) {
	t.Run("401 without credentials is not retried", func(t *testing.T) {
		requests := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			requests++
			w.Header().Set("WWW-Authenticate", `Digest realm="rpc", nonce="n", qop="auth"`)
			w.WriteHeader(http.StatusUnauthorized)
		}))
		t.Cleanup(srv.Close)
		_, err := clientFor(srv).GetBalance()
		if err == nil || !strings.Contains(err.Error(), "HTTP 401") {
			t.Fatalf("err=%v, want HTTP 401", err)
		}
		if requests != 1 {
			t.Fatalf("requests=%d, want 1", requests)
		}
	})

	t.Run("unsupported challenge", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("WWW-Authenticate", `Basic realm="rpc"`)
			w.WriteHeader(http.StatusUnauthorized)
		}))
		t.Cleanup(srv.Close)
		c := NewClient(strings.TrimPrefix(srv.URL, "http://"), "user", "pass")
		_, err := c.GetBalance()
		if err == nil || !strings.Contains(err.Error(), "неподдерживаемый") {
			t.Fatalf("err=%v, want unsupported challenge", err)
		}
	})

	t.Run("legacy no-qop with quoted comma", func(t *testing.T) {
		requests := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests++
			if requests == 1 {
				w.Header().Set("WWW-Authenticate", `Digest realm="rpc,legacy", nonce="n", opaque="opaque-token"`)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			auth := r.Header.Get("Authorization")
			if !strings.Contains(auth, `realm="rpc,legacy"`) || !strings.Contains(auth, `opaque="opaque-token"`) {
				t.Errorf("неполный legacy digest header: %s", auth)
			}
			if strings.Contains(auth, "qop=") || strings.Contains(auth, "cnonce=") {
				t.Errorf("qop-поля добавлены в legacy challenge: %s", auth)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"result": map[string]any{"balance": uint64(1), "unlocked_balance": uint64(1)}})
		}))
		t.Cleanup(srv.Close)
		c := NewClient(strings.TrimPrefix(srv.URL, "http://"), "user", "pass")
		if _, err := c.GetBalance(); err != nil {
			t.Fatal(err)
		}
		if requests != 2 {
			t.Fatalf("requests=%d, want 2", requests)
		}
	})
}

func TestValidateLoopbackAddress(t *testing.T) {
	for _, good := range []string{"127.0.0.1:18083", "127.42.0.1:1", "[::1]:18083"} {
		if err := ValidateLoopbackAddress(good); err != nil {
			t.Fatalf("%q rejected: %v", good, err)
		}
	}
	for _, bad := range []string{"localhost:18083", "192.0.2.1:18083", "example.com:80", "127.0.0.1", "%"} {
		if err := ValidateLoopbackAddress(bad); err == nil {
			t.Fatalf("unsafe RPC address %q accepted", bad)
		}
	}
}
