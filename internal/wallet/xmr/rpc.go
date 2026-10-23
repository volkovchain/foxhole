// Package xmr драйвит официальный monero-wallet-rpc (JSON-RPC на loopback) — Foxhole НЕ
// реализует крипту Monero сам (стелс-адреса/RingCT/CLSAG — это monero-wallet-rpc поверх monerod).
// Foxhole здесь — оркестратор: хранит пароль wallet-файла под DEK, открывает/закрывает кошелёк,
// читает баланс/адреса/историю и инициирует переводы через RPC.
//
// ВАЖНО (ограничение, docs/04 §8): monero-wallet-rpc держит ключи В СВОЁМ процессе, вне memguard.
// Foxhole хранит только ПАРОЛЬ wallet-файла под DEK и передаёт его через open_wallet — на ноду в
// открытом виде пароль не кладётся. Локальный RPC — по loopback, НЕ через Tor (это один хост);
// наружу через Tor ходит monerod (см. deploy, prompts/09).
//
// Суммы — только целочисленно (piconero, uint64; 1 XMR = 1e12 piconero). JSON-числа сумм
// декодируются прямо в uint64 (без float — иначе потеря точности выше 2^53).
package xmr

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// Client — JSON-RPC клиент к monero-wallet-rpc (endpoint .../json_rpc), с опциональной
// HTTP-digest-аутентификацией (monero-wallet-rpc --rpc-login user:pass).
type Client struct {
	endpoint string
	http     *http.Client
	user     string
	pass     string
	ctx      context.Context
}

// NewClient создаёт клиент. addr — host:port monero-wallet-rpc (loopback). user/pass пусты =
// без аутентификации (RPC защищён только loopback+firewall).
func NewClient(addr, user, pass string) *Client {
	return &Client{
		endpoint: "http://" + addr + "/json_rpc",
		http:     &http.Client{Timeout: 60 * time.Second},
		user:     user,
		pass:     pass,
		ctx:      context.Background(),
	}
}

// WithContext возвращает неизменяемый request-scoped client. Отмена ctx прерывает текущий RPC,
// позволяя foxholed заблокировать контур без ожидания timeout HTTP-клиента.
func (c *Client) WithContext(ctx context.Context) *Client {
	clone := *c
	clone.ctx = ctx
	return &clone
}

// ValidateLoopbackAddress отклоняет hostname и не-loopback endpoint. Числовой адрес исключает
// неоднозначность DNS/rebinding в незашифрованном HTTP control channel к monero-wallet-rpc.
func ValidateLoopbackAddress(addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || port == "" {
		return errors.New("xmr: RPC-адрес должен быть loopback IP в формате host:port")
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return errors.New("xmr: RPC разрешён только на числовом loopback IP")
	}
	return nil
}

type rpcRequest struct {
	JSONRPC string `json:"jsonrpc"`
	ID      string `json:"id"`
	Method  string `json:"method"`
	Params  any    `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (e *rpcError) Error() string {
	return fmt.Sprintf("monero-wallet-rpc: %s (код %d)", e.Message, e.Code)
}

// call выполняет JSON-RPC метод и десериализует result в out. Никогда не логирует params/result
// (адреса/суммы/пароль чувствительны).
func (c *Client) call(method string, params, out any) error {
	body, err := json.Marshal(rpcRequest{JSONRPC: "2.0", ID: "0", Method: method, Params: params})
	if err != nil {
		return err
	}
	resp, err := c.do(body)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("monero-wallet-rpc: HTTP %d", resp.StatusCode)
	}
	var envelope struct {
		Error  *rpcError       `json:"error"`
		Result json.RawMessage `json:"result"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&envelope); err != nil {
		return err
	}
	if envelope.Error != nil {
		return envelope.Error
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(envelope.Result, out)
}

// do отправляет запрос, при необходимости проходя HTTP-digest-челлендж (monero-wallet-rpc).
func (c *Client) do(body []byte) (*http.Response, error) {
	req, err := http.NewRequestWithContext(c.ctx, http.MethodPost, c.endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusUnauthorized || c.user == "" {
		return resp, nil
	}
	// Digest-челлендж: строим Authorization и повторяем запрос.
	challenge := resp.Header.Get("WWW-Authenticate")
	_ = resp.Body.Close()
	auth, err := c.digestAuth(challenge, http.MethodPost)
	if err != nil {
		return nil, err
	}
	req2, err := http.NewRequestWithContext(c.ctx, http.MethodPost, c.endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req2.Header.Set("Content-Type", "application/json")
	req2.Header.Set("Authorization", auth)
	return c.http.Do(req2)
}

// digestAuth вычисляет заголовок Authorization: Digest (RFC 2617, qop=auth, MD5) для челленджа.
func (c *Client) digestAuth(challenge, method string) (string, error) {
	if !strings.HasPrefix(strings.ToLower(challenge), "digest ") {
		return "", fmt.Errorf("xmr: неподдерживаемый auth-челлендж")
	}
	p := parseChallenge(challenge[len("Digest "):])
	realm, nonce, qop, opaque := p["realm"], p["nonce"], p["qop"], p["opaque"]
	uri := "/json_rpc"
	cnonce, err := randomHex(8)
	if err != nil {
		return "", err
	}
	const nc = "00000001"
	ha1 := md5hex(c.user + ":" + realm + ":" + c.pass)
	ha2 := md5hex(method + ":" + uri)
	var response string
	if strings.Contains(qop, "auth") {
		qop = "auth"
		response = md5hex(strings.Join([]string{ha1, nonce, nc, cnonce, qop, ha2}, ":"))
	} else {
		response = md5hex(ha1 + ":" + nonce + ":" + ha2)
	}
	var b strings.Builder
	fmt.Fprintf(&b, `Digest username=%q, realm=%q, nonce=%q, uri=%q, response=%q`, c.user, realm, nonce, uri, response)
	if qop == "auth" {
		fmt.Fprintf(&b, `, qop=auth, nc=%s, cnonce=%q`, nc, cnonce)
	}
	if opaque != "" {
		fmt.Fprintf(&b, `, opaque=%q`, opaque)
	}
	b.WriteString(`, algorithm=MD5`)
	return b.String(), nil
}

// parseChallenge разбирает пары key=value (value в кавычках или без) из digest-челленджа.
func parseChallenge(s string) map[string]string {
	out := map[string]string{}
	for _, part := range splitTopLevel(s) {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		out[strings.ToLower(strings.TrimSpace(k))] = strings.Trim(strings.TrimSpace(v), `"`)
	}
	return out
}

// splitTopLevel делит по запятым, не разрывая значения в кавычках.
func splitTopLevel(s string) []string {
	var parts []string
	var cur strings.Builder
	inQuote := false
	for _, r := range s {
		switch {
		case r == '"':
			inQuote = !inQuote
			cur.WriteRune(r)
		case r == ',' && !inQuote:
			parts = append(parts, cur.String())
			cur.Reset()
		default:
			cur.WriteRune(r)
		}
	}
	if cur.Len() > 0 {
		parts = append(parts, cur.String())
	}
	return parts
}

func md5hex(s string) string {
	sum := md5.Sum([]byte(s))
	return hex.EncodeToString(sum[:])
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
