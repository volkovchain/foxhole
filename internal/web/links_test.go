package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

var linkIDRe = regexp.MustCompile(`/links/([0-9a-f]{8,})/edit`)

// grabLinkCSRF берёт CSRF-токен со страницы формы новой ссылки.
func grabLinkCSRF(t *testing.T, cl *http.Client, base string) string {
	t.Helper()
	resp, err := cl.Get(base + "/links/new")
	if err != nil {
		t.Fatal(err)
	}
	m := csrfRe.FindStringSubmatch(body(t, resp))
	if m == nil {
		t.Fatal("csrf-токен не найден на /links/new")
	}
	return m[1]
}

func setupAndLogin(t *testing.T, cl *http.Client, base string) {
	t.Helper()
	doSetup(t, cl, base, "login", "duress")
	doLogin(t, cl, base, "login").Body.Close()
}

func TestLinksCRUD(t *testing.T) {
	s, _, _ := newTestServer(t)
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	cl := newClient(t)
	setupAndLogin(t, cl, ts.URL)
	csrf := grabLinkCSRF(t, cl, ts.URL)

	// создаём ссылку
	resp, err := cl.PostForm(ts.URL+"/links/new", url.Values{
		"csrf": {csrf}, "title": {"SecureDrop"},
		"url": {"https://sdolvtfhatvsysc6l34d65ymdi.onion"}, "tags": {"news, tor"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("create: status %d body %s", resp.StatusCode, body(t, resp))
	}
	resp.Body.Close()

	// список содержит кликабельную ссылку с rel и target
	list := body(t, mustGet(t, cl, ts.URL+"/links"))
	if !strings.Contains(list, "SecureDrop") {
		t.Fatalf("список без ссылки: %s", list)
	}
	if !strings.Contains(list, `href="https://sdolvtfhatvsysc6l34d65ymdi.onion"`) {
		t.Fatalf("ссылка не кликабельна: %s", list)
	}
	if !strings.Contains(list, `rel="noreferrer noopener"`) {
		t.Fatalf("нет rel=noreferrer noopener: %s", list)
	}

	m := linkIDRe.FindStringSubmatch(list)
	if m == nil {
		t.Fatalf("id ссылки не найден: %s", list)
	}
	id := m[1]

	// редактируем
	resp, err = cl.PostForm(ts.URL+"/links/"+id+"/edit", url.Values{
		"csrf": {csrf}, "title": {"SecureDrop (обновл.)"},
		"url": {"https://example.org"}, "tags": {"news"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("update: status %d", resp.StatusCode)
	}
	resp.Body.Close()

	list = body(t, mustGet(t, cl, ts.URL+"/links"))
	if !strings.Contains(list, "SecureDrop (обновл.)") || !strings.Contains(list, `href="https://example.org"`) {
		t.Fatalf("правка не применилась: %s", list)
	}

	// удаляем
	resp, err = cl.PostForm(ts.URL+"/links/"+id+"/delete", url.Values{"csrf": {csrf}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	list = body(t, mustGet(t, cl, ts.URL+"/links"))
	if strings.Contains(list, "example.org") {
		t.Fatalf("ссылка не удалена: %s", list)
	}
}

func TestLinksTagFilter(t *testing.T) {
	s, _, _ := newTestServer(t)
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	cl := newClient(t)
	setupAndLogin(t, cl, ts.URL)
	csrf := grabLinkCSRF(t, cl, ts.URL)

	add := func(title, u, tags string) {
		resp, err := cl.PostForm(ts.URL+"/links/new", url.Values{
			"csrf": {csrf}, "title": {title}, "url": {u}, "tags": {tags},
		})
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	add("GitHub", "https://github.com", "work, git")
	add("AWS", "https://aws.amazon.com", "work, cloud")
	add("Blog", "https://blog.me", "personal")

	work := body(t, mustPostForm(t, cl, ts.URL+"/links/search", url.Values{"csrf": {csrf}, "tag": {"work"}}))
	if !strings.Contains(work, "GitHub") || !strings.Contains(work, "AWS") {
		t.Fatalf("фильтр work должен содержать GitHub и AWS: %s", work)
	}
	if strings.Contains(work, ">Blog<") || strings.Contains(work, "blog.me") {
		t.Fatalf("фильтр work не должен содержать Blog: %s", work)
	}
}

func TestLinksRejectsBadURL(t *testing.T) {
	s, _, _ := newTestServer(t)
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	cl := newClient(t)
	setupAndLogin(t, cl, ts.URL)
	csrf := grabLinkCSRF(t, cl, ts.URL)

	// javascript: — форма должна вернуться с ошибкой, ссылка не создаётся
	resp, err := cl.PostForm(ts.URL+"/links/new", url.Values{
		"csrf": {csrf}, "title": {"Evil"}, "url": {"javascript:alert(1)"},
	})
	if err != nil {
		t.Fatal(err)
	}
	page := body(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("ожидался 200 с формой и ошибкой, получен %d", resp.StatusCode)
	}
	if !strings.Contains(page, "корректный URL") {
		t.Fatalf("нет сообщения об ошибке валидации: %s", page)
	}
	// в списке пусто
	list := body(t, mustGet(t, cl, ts.URL+"/links"))
	if strings.Contains(list, "Evil") || strings.Contains(list, "javascript:") {
		t.Fatalf("опасная ссылка сохранена: %s", list)
	}
}

func TestLinksRequireCSRF(t *testing.T) {
	s, _, _ := newTestServer(t)
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	cl := newClient(t)
	setupAndLogin(t, cl, ts.URL)

	// POST без csrf → 403
	resp, err := cl.PostForm(ts.URL+"/links/new", url.Values{
		"title": {"NoCSRF"}, "url": {"https://x.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("POST без CSRF: status %d, want 403", resp.StatusCode)
	}
	resp.Body.Close()
}

func TestLinksRequireAuth(t *testing.T) {
	s, _, _ := newTestServer(t)
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	cl := newClient(t)
	doSetup(t, cl, ts.URL, "login", "duress")
	// без входа GET /links → редирект на корень
	resp := mustGet(t, cl, ts.URL+"/links")
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("неаутентифицированный /links: status %d, want 303", resp.StatusCode)
	}
	resp.Body.Close()
}
