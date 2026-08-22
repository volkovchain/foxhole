package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

var nickRe = regexp.MustCompile(`<code class="nick">([^<]+)</code>`)

// TestNickGenFlow проверяет серверный (без JS) поток генерации ников: POST
// /nick/gen перерисовывает страницу с батчем кандидатов (200, без редиректа),
// уважает count, не ослабляет CSP и напоминает, что доступность не проверяется.
func TestNickGenFlow(t *testing.T) {
	s, _, _ := newTestServer(t)
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	cl := newClient(t)
	doSetup(t, cl, ts.URL, "login", "duress")
	doLogin(t, cl, ts.URL, "login").Body.Close()
	csrf := grabCSRF(t, cl, ts.URL)

	// GET-форма доступна и содержит явную оговорку про доступность.
	form := body(t, mustGet(t, cl, ts.URL+"/nick"))
	if !strings.Contains(form, "не проверяется") {
		t.Fatalf("на форме нет оговорки о непроверяемой доступности: %s", form)
	}

	resp, err := cl.PostForm(ts.URL+"/nick/gen", url.Values{
		"csrf": {csrf}, "count": {"6"}, "style": {""}, "level": {"balanced"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("nick/gen: ожидался 200 (перерисовка), получен %d", resp.StatusCode)
	}
	if loc := resp.Header.Get("Location"); loc != "" {
		t.Fatalf("nick/gen не должен редиректить, Location=%q", loc)
	}
	// CSP не ослаблена — как на остальных страницах контура.
	if csp := resp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") {
		t.Fatalf("неожиданный CSP: %q", csp)
	}
	page := body(t, resp)

	nicks := nickRe.FindAllStringSubmatch(page, -1)
	if len(nicks) != 6 {
		t.Fatalf("ожидалось 6 кандидатов, найдено %d", len(nicks))
	}
	seen := map[string]bool{}
	for _, m := range nicks {
		nick := m[1]
		if nick == "" {
			t.Error("пустой ник в выдаче")
		}
		if seen[nick] {
			t.Errorf("дубликат ника в батче: %q", nick)
		}
		seen[nick] = true
	}
}

// TestNickStyleFilter проверяет, что выбор конкретного стиля работает через форму.
func TestNickStyleFilter(t *testing.T) {
	s, _, _ := newTestServer(t)
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	cl := newClient(t)
	doSetup(t, cl, ts.URL, "login", "duress")
	doLogin(t, cl, ts.URL, "login").Body.Close()
	csrf := grabCSRF(t, cl, ts.URL)

	resp, err := cl.PostForm(ts.URL+"/nick/gen", url.Values{
		"csrf": {csrf}, "count": {"5"}, "style": {"invented"}, "level": {"unique"},
	})
	if err != nil {
		t.Fatal(err)
	}
	page := body(t, resp)
	if n := len(nickRe.FindAllString(page, -1)); n != 5 {
		t.Fatalf("ожидалось 5 кандидатов для стиля invented, найдено %d", n)
	}
	// Метка стиля должна упоминаться рядом с результатами.
	if !strings.Contains(page, "invented") {
		t.Errorf("страница не отражает выбранный стиль invented")
	}
}

// TestNickAuthGate — утилита закрыта requireAuth: без сессии редирект на /.
func TestNickAuthGate(t *testing.T) {
	s, _, _ := newTestServer(t)
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	cl := newClient(t)
	doSetup(t, cl, ts.URL, "login", "duress")
	// без входа
	resp := mustGet(t, cl, ts.URL+"/nick")
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("ожидался редирект 303 без сессии, получен %d", resp.StatusCode)
	}
	resp.Body.Close()
}
