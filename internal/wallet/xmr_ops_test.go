package wallet

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"foxhole/internal/wallet/xmr"
)

func TestInitXMRValidationAndPersistence(t *testing.T) {
	for _, tc := range []struct {
		name, network, file string
	}{
		{"empty network", "", "wallet"},
		{"unknown network", "testnet", "wallet"},
		{"empty wallet file", "stagenet", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newStore(t)
			if err := s.InitXMR(tc.network, tc.file, "secret"); err == nil {
				t.Fatal("невалидные параметры XMR приняты")
			}
			if s.HasXMR() {
				t.Fatal("ошибка InitXMR изменила store")
			}
		})
	}

	s := newStore(t)
	if err := s.InitXMR("stagenet", "wallet", "secret"); err != nil {
		t.Fatal(err)
	}
	got, err := s.XMR()
	if err != nil {
		t.Fatal(err)
	}
	want := XMRWallet{Network: "stagenet", WalletFile: "wallet", WalletPass: "secret"}
	if got != want {
		t.Fatalf("XMR=%+v, want %+v", got, want)
	}
}

type xmrRPCCall struct {
	method string
	params json.RawMessage
}

func xmrServiceServer(t *testing.T, failMethod string) (*httptest.Server, *[]xmrRPCCall) {
	t.Helper()
	var mu sync.Mutex
	calls := []xmrRPCCall{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var req struct {
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode request: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		calls = append(calls, xmrRPCCall{method: req.Method, params: append(json.RawMessage(nil), req.Params...)})
		mu.Unlock()
		if req.Method == failMethod {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0", "id": "0",
				"error": map[string]any{"code": -1, "message": "forced failure"},
			})
			return
		}
		var result any = map[string]any{}
		switch req.Method {
		case "get_balance":
			result = map[string]any{"balance": uint64(9_000_000_000_000_000_007), "unlocked_balance": uint64(8)}
		case "get_address", "create_address":
			result = map[string]any{"address": "5FakeStagenetAddress"}
		case "validate_address":
			result = map[string]any{"valid": true}
		case "query_key":
			result = map[string]any{"key": "twenty five secret words"}
		case "get_transfers":
			result = map[string]any{"pool": []map[string]any{{"txid": "pool", "amount": uint64(4), "confirmations": uint64(0)}}}
		case "transfer":
			result = map[string]any{"tx_hash": "tx-hash", "amount": uint64(7), "fee": uint64(2)}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": "0", "result": result})
	}))
	t.Cleanup(srv.Close)
	return srv, &calls
}

func xmrClientForServer(srv *httptest.Server) *xmr.Client {
	return xmr.NewClient(strings.TrimPrefix(srv.URL, "http://"), "", "")
}

func TestXMRServiceLifecycleAndMethods(t *testing.T) {
	s := newStore(t)
	if err := s.InitXMR("stagenet", "wallet", "secret"); err != nil {
		t.Fatal(err)
	}
	srv, calls := xmrServiceServer(t, "")
	svc := NewXMRService(s, xmrClientForServer(srv))

	if svc.Network() != "" {
		t.Fatalf("Network до Start=%q, want empty", svc.Network())
	}
	if err := svc.Start(); err != nil {
		t.Fatal(err)
	}
	if svc.Network() != "stagenet" {
		t.Fatalf("Network=%q, want stagenet", svc.Network())
	}
	if err := svc.CreateWallet("new-wallet", "new-pass"); err != nil {
		t.Fatal(err)
	}
	bal, err := svc.Balance()
	if err != nil || bal.Total != 9_000_000_000_000_000_007 || bal.Unlocked != 8 {
		t.Fatalf("Balance=%+v err=%v", bal, err)
	}
	if addr, err := svc.Address(); err != nil || addr != "5FakeStagenetAddress" {
		t.Fatalf("Address=%q err=%v", addr, err)
	}
	if addr, err := svc.NewSubaddress(); err != nil || addr != "5FakeStagenetAddress" {
		t.Fatalf("NewSubaddress=%q err=%v", addr, err)
	}
	if valid, err := svc.ValidateAddress("5Recipient"); err != nil || !valid {
		t.Fatalf("ValidateAddress=%v err=%v", valid, err)
	}
	if seed, err := svc.Mnemonic(); err != nil || seed != "twenty five secret words" {
		t.Fatalf("Mnemonic=%q err=%v", seed, err)
	}
	history, err := svc.History()
	if err != nil || len(history) != 1 || !history[0].Incoming || history[0].TxID != "pool" {
		t.Fatalf("History=%+v err=%v", history, err)
	}
	result, err := svc.Send("5Recipient", 7)
	if err != nil || result.TxHash != "tx-hash" || result.AmountPico != 7 || result.FeePico != 2 {
		t.Fatalf("Send=%+v err=%v", result, err)
	}
	if err := svc.Stop(); err != nil {
		t.Fatal(err)
	}

	wantMethods := []string{"open_wallet", "create_wallet", "get_balance", "get_address", "create_address", "validate_address", "query_key", "get_transfers", "transfer", "close_wallet"}
	if len(*calls) != len(wantMethods) {
		t.Fatalf("RPC calls=%d, want %d: %+v", len(*calls), len(wantMethods), *calls)
	}
	for i, want := range wantMethods {
		if (*calls)[i].method != want {
			t.Fatalf("RPC call[%d]=%q, want %q", i, (*calls)[i].method, want)
		}
	}
	var openParams struct {
		Filename string `json:"filename"`
		Password string `json:"password"`
	}
	if err := json.Unmarshal((*calls)[0].params, &openParams); err != nil {
		t.Fatal(err)
	}
	if openParams.Filename != "wallet" || openParams.Password != "secret" {
		t.Fatalf("open_wallet params=%+v", openParams)
	}
}

func TestXMRServiceStartFailsClosed(t *testing.T) {
	t.Run("missing configuration", func(t *testing.T) {
		srv, calls := xmrServiceServer(t, "")
		svc := NewXMRService(newStore(t), xmrClientForServer(srv))
		if err := svc.Start(); !errors.Is(err, ErrNotFound) {
			t.Fatalf("Start err=%v, want ErrNotFound", err)
		}
		if len(*calls) != 0 {
			t.Fatalf("RPC вызван без XMR-конфигурации: %+v", *calls)
		}
		if svc.Network() != "" {
			t.Fatalf("Network после отказа=%q, want empty", svc.Network())
		}
	})

	t.Run("RPC open failure", func(t *testing.T) {
		s := newStore(t)
		if err := s.InitXMR("mainnet", "wallet", "secret"); err != nil {
			t.Fatal(err)
		}
		srv, _ := xmrServiceServer(t, "open_wallet")
		svc := NewXMRService(s, xmrClientForServer(srv))
		if err := svc.Start(); err == nil || !strings.Contains(err.Error(), "forced failure") {
			t.Fatalf("Start err=%v, want RPC failure", err)
		}
		if svc.Network() != "" {
			t.Fatalf("неуспешный Start опубликовал Network=%q", svc.Network())
		}
	})
}
