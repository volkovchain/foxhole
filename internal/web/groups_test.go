package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"foxhole/internal/wallet"
	"foxhole/internal/wallet/btc"
)

func TestOrganizationAcrossSections(t *testing.T) {
	s, _, _ := newTestServer(t)
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	cl := newClient(t)
	setupAndLogin(t, cl, ts.URL)
	csrf := grabToken(t, cl, ts.URL+"/vault/new")
	post := func(path string, values url.Values) *http.Response {
		t.Helper()
		values.Set("csrf", csrf)
		return mustPostForm(t, cl, ts.URL+path, values)
	}
	save := func(path string, values url.Values) {
		t.Helper()
		resp := post(path, values)
		if resp.StatusCode != http.StatusSeeOther {
			t.Fatalf("%s: %d %s", path, resp.StatusCode, body(t, resp))
		}
		if strings.Contains(resp.Header.Get("Location"), "?") {
			t.Fatal("приватные значения в Location")
		}
		resp.Body.Close()
	}
	save("/groups/save", url.Values{"name": {"Работа"}})
	s.mu.Lock()
	group := s.sess.Vault().Groups()[0].ID
	s.mu.Unlock()
	if page := body(t, post("/groups/save", url.Values{"name": {"работа"}})); !strings.Contains(page, "уже существует") {
		t.Fatal("принят дубликат")
	}
	for _, v := range []struct{ title, group, tags string }{{"AccessA", group, "work, prod"}, {"AccessB", group, "work"}, {"AccessC", "", "work, prod"}} {
		save("/vault/new", url.Values{"title": {v.title}, "secret": {"secret"}, "group": {v.group}, "tags": {v.tags}})
	}
	save("/links/new", url.Values{"title": {"LinkA"}, "url": {"https://example.test"}, "group": {group}, "tags": {"work, prod"}})
	save("/links/new", url.Values{"title": {"LinkB"}, "url": {"https://other.test"}, "tags": {"work"}})
	s.mu.Lock()
	err := s.sess.Wallet().InitBTC(walletTestMnemonic, btc.Testnet)
	if err == nil {
		err = s.sess.Wallet().SetXMR(wallet.XMRWallet{Network: "stagenet", WalletFile: "test"})
	}
	s.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	save("/wallet/btc/labels", url.Values{"group": {group}, "tags": {"work, prod, WORK"}})
	save("/wallet/xmr/labels", url.Values{"tags": {"personal"}})
	for _, tc := range []struct{ path, yes, no string }{{"/vault/search", ">AccessA<", ">AccessB<"}, {"/links/search", ">LinkA<", ">LinkB<"}, {"/wallet/search", "<h2>Bitcoin</h2>", "<h2>Monero</h2>"}} {
		resp := post(tc.path, url.Values{"group": {group}, "tag": {"WORK", "prod"}})
		if !strings.Contains(resp.Header.Get("Cache-Control"), "no-store") {
			t.Fatal("нет no-store")
		}
		page := body(t, resp)
		if !strings.Contains(page, tc.yes) || strings.Contains(page, tc.no) || strings.Contains(page, ">AccessC<") {
			t.Fatalf("неверный комбинированный фильтр %s", tc.path)
		}
		if !strings.Contains(page, `value="work" checked`) || !strings.Contains(page, `value="prod" checked`) || !strings.Contains(page, `value="`+group+`" selected`) {
			t.Fatalf("не сохраняется фильтр %s", tc.path)
		}
	}
	// Форма генерации и ошибка валидации сохраняют группу и несколько тегов.
	for _, path := range []string{"/vault/gen", "/vault/new"} {
		page := body(t, post(path, url.Values{"group": {group}, "tags": {"work, prod"}, "gen_action": {"/vault/new"}}))
		if !strings.Contains(page, `value="`+group+`" selected`) || !strings.Contains(page, `value="work, prod"`) {
			t.Fatalf("потеря данных формы %s", path)
		}
	}
	s.mu.Lock()
	record, _, _ := s.sess.Vault().Find("AccessA")
	id := record.ID
	s.mu.Unlock()
	page := body(t, mustGet(t, cl, ts.URL+"/vault/"+id+"/edit"))
	if !strings.Contains(page, `value="`+group+`" selected`) {
		t.Fatal("форма правки потеряла группу")
	}
	save("/vault/"+id+"/edit", url.Values{"title": {"AccessA"}, "secret": {"secret"}, "group": {group}, "tags": {"work, prod"}})
	save("/groups/save", url.Values{"id": {group}, "name": {"Проекты"}})
	for _, path := range []string{"/vault", "/links", "/wallet", "/vault/" + id} {
		page := body(t, mustGet(t, cl, ts.URL+path))
		if !strings.Contains(page, "Проекты") || strings.Contains(page, "Работа") {
			t.Fatalf("rename не виден в %s", path)
		}
	}
	// Реальное закрытие сессии и повторное открытие файлов.
	save("/logout", url.Values{})
	doLogin(t, cl, ts.URL, "login").Body.Close()
	csrf = grabToken(t, cl, ts.URL+"/vault/new")
	page = body(t, post("/wallet/search", url.Values{"group": {group}, "tag": {"prod"}}))
	if !strings.Contains(page, "Bitcoin") || !strings.Contains(page, "Проекты") {
		t.Fatal("метки потеряны после входа")
	}
	save("/groups/delete", url.Values{"id": {group}})
	for _, tc := range []struct{ path, match string }{{"/vault/search", ">AccessA<"}, {"/links/search", ">LinkA<"}, {"/wallet/search", "<h2>Bitcoin</h2>"}} {
		page := body(t, post(tc.path, url.Values{"group": {"-"}, "tag": {"work", "prod"}}))
		if !strings.Contains(page, tc.match) || strings.Contains(page, "Проекты") {
			t.Fatalf("удаление группы потеряло данные %s", tc.path)
		}
	}
	// Удалённый ID не принимается при новом назначении.
	page = body(t, post("/vault/new", url.Values{"title": {"bad"}, "secret": {"s"}, "group": {group}}))
	if !strings.Contains(page, "группа не найдена") {
		t.Fatal("принята удалённая группа")
	}
	resp := post("/wallet/btc/labels", url.Values{"group": {group}})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatal("принята удалённая группа кошелька")
	}
	resp.Body.Close()
}

func TestOrganizationAuthCSRFAndEscaping(t *testing.T) {
	s, clk, _ := newTestServer(t)
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	cl := newClient(t)
	resp := mustGet(t, cl, ts.URL+"/groups")
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatal("группы доступны без входа")
	}
	resp.Body.Close()
	setupAndLogin(t, cl, ts.URL)
	csrf := grabToken(t, cl, ts.URL+"/groups")
	for _, path := range []string{"/groups/save", "/groups/delete", "/wallet/btc/labels", "/wallet/search"} {
		resp := mustPostForm(t, cl, ts.URL+path, url.Values{"name": {"bad"}})
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("нет CSRF: %s %d", path, resp.StatusCode)
		}
		resp.Body.Close()
	}
	resp = mustPostForm(t, cl, ts.URL+"/groups/save", url.Values{"csrf": {csrf}, "name": {`<script>alert(1)</script>`}})
	resp.Body.Close()
	page := body(t, mustGet(t, cl, ts.URL+"/groups"))
	if strings.Contains(page, "<script>alert") || !strings.Contains(page, "&lt;script&gt;") {
		t.Fatal("имя группы не экранировано")
	}
	resp = mustGet(t, cl, ts.URL+"/groups/delete")
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatal("мутация через GET")
	}
	resp.Body.Close()
	clk.advance(s.idleTimeout + 1)
	resp = mustGet(t, cl, ts.URL+"/groups")
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatal("idle-lock не защищает группы")
	}
	resp.Body.Close()
}
