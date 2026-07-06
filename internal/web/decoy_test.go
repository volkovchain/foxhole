package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

var decoyIDRe = regexp.MustCompile(`/decoy/([0-9a-f]{8,})/delete`)

// decoyTestSession поднимает сервер, создаёт контур (v2 с пустым decoy) и входит паролём входа.
// Возвращает httptest-сервер, залогиненного клиента и csrf-токен сессии.
func decoyTestSession(t *testing.T, login, duress string) (*httptest.Server, *http.Client, string) {
	t.Helper()
	s, _, _ := newTestServer(t)
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	cl := newClient(t)
	doSetup(t, cl, ts.URL, login, duress)
	doLogin(t, cl, ts.URL, login).Body.Close()
	return ts, cl, grabCSRF(t, cl, ts.URL)
}

func postOK(t *testing.T, cl *http.Client, u string, v url.Values) {
	t.Helper()
	resp, err := cl.PostForm(u, v)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("POST %s: статус %d, тело %s", u, resp.StatusCode, body(t, resp))
	}
	resp.Body.Close()
}

// TestDecoySettingsSectionNormalSession: в обычной сессии в настройках есть секция decoy и ссылка
// на управление (контур v2 из коробки после setup).
func TestDecoySettingsSectionNormalSession(t *testing.T) {
	ts, cl, _ := decoyTestSession(t, "login-pass", "duress-pass")
	b := body(t, mustGet(t, cl, ts.URL+"/settings"))
	if !strings.Contains(b, "Подставной контур") {
		t.Fatal("в обычной сессии ожидалась секция decoy в настройках")
	}
	if !strings.Contains(b, `href="/decoy"`) {
		t.Fatal("ожидалась ссылка на управление decoy (контур v2)")
	}
}

// TestDecoyPageCRUD: добавление и удаление записи подставного сейфа через web.
func TestDecoyPageCRUD(t *testing.T) {
	ts, cl, csrf := decoyTestSession(t, "login-pass", "duress-pass")
	postOK(t, cl, ts.URL+"/decoy/new", url.Values{
		"csrf": {csrf}, "title": {"Netflix"}, "type": {"password"},
		"username": {"user@x"}, "secret": {"fakepass"}, "rotation_days": {"0"},
	})
	page := body(t, mustGet(t, cl, ts.URL+"/decoy"))
	if !strings.Contains(page, "Netflix") {
		t.Fatalf("decoy-запись не видна на странице: %s", page)
	}
	m := decoyIDRe.FindStringSubmatch(page)
	if m == nil {
		t.Fatal("id decoy-записи не найден в разметке")
	}
	postOK(t, cl, ts.URL+"/decoy/"+m[1]+"/delete", url.Values{"csrf": {csrf}})
	if page := body(t, mustGet(t, cl, ts.URL+"/decoy")); strings.Contains(page, "Netflix") {
		t.Fatal("decoy-запись не удалилась")
	}
}

// TestDecoyIsolatedFromRealVault: реальный сейф и подставной не пересекаются.
func TestDecoyIsolatedFromRealVault(t *testing.T) {
	ts, cl, csrf := decoyTestSession(t, "login-pass", "duress-pass")
	postOK(t, cl, ts.URL+"/vault/new", url.Values{
		"csrf": {csrf}, "title": {"RealBank"}, "type": {"password"}, "secret": {"real"}, "rotation_days": {"0"},
	})
	postOK(t, cl, ts.URL+"/decoy/new", url.Values{
		"csrf": {csrf}, "title": {"FakeNetflix"}, "type": {"password"}, "secret": {"fake"}, "rotation_days": {"0"},
	})
	vaultPage := body(t, mustGet(t, cl, ts.URL+"/vault"))
	if !strings.Contains(vaultPage, "RealBank") || strings.Contains(vaultPage, "FakeNetflix") {
		t.Fatal("сейф обязан показывать реальную запись и НЕ показывать decoy")
	}
	decoyPage := body(t, mustGet(t, cl, ts.URL+"/decoy"))
	if !strings.Contains(decoyPage, "FakeNetflix") || strings.Contains(decoyPage, "RealBank") {
		t.Fatal("decoy обязан показывать подставную запись и НЕ показывать реальную")
	}
}

// TestDecoyVisibleUnderDuressLogin — ядро на web-уровне: вход duress-паролём открывает засеянный
// decoy, реальные данные уничтожены.
func TestDecoyVisibleUnderDuressLogin(t *testing.T) {
	ts, cl, csrf := decoyTestSession(t, "login-pass", "duress-pass")
	postOK(t, cl, ts.URL+"/vault/new", url.Values{
		"csrf": {csrf}, "title": {"RealSecret"}, "type": {"password"}, "secret": {"real"}, "rotation_days": {"0"},
	})
	postOK(t, cl, ts.URL+"/decoy/new", url.Values{
		"csrf": {csrf}, "title": {"DecoyGmail"}, "type": {"password"}, "secret": {"fake"}, "rotation_days": {"0"},
	})

	// Вход duress-паролём (новый клиент).
	cl2 := newClient(t)
	resp := doLogin(t, cl2, ts.URL, "duress-pass")
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/vault" {
		t.Fatalf("duress login: статус %d loc %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	resp.Body.Close()

	vaultPage := body(t, mustGet(t, cl2, ts.URL+"/vault"))
	if !strings.Contains(vaultPage, "DecoyGmail") {
		t.Fatalf("под duress ожидался decoy [DecoyGmail]: %s", vaultPage)
	}
	if strings.Contains(vaultPage, "RealSecret") {
		t.Fatal("реальный секрет виден под duress — утечка")
	}

	// Старый пароль входа больше не открывает контур.
	cl3 := newClient(t)
	resp = doLogin(t, cl3, ts.URL, "login-pass")
	loc := resp.Header.Get("Location")
	resp.Body.Close()
	if loc == "/vault" {
		t.Fatal("старый пароль входа работает после duress — реальный контур не уничтожен")
	}
}

// TestDecoyHiddenInDuressSession: в duress-сессии управление decoy не должно проявляться — ни
// секции в настройках, ни доступного маршрута /decoy (иначе выдали бы механизм принуждающему).
func TestDecoyHiddenInDuressSession(t *testing.T) {
	ts, _, _ := decoyTestSession(t, "login-pass", "duress-pass")
	cl := newClient(t)
	doLogin(t, cl, ts.URL, "duress-pass").Body.Close()

	if s := body(t, mustGet(t, cl, ts.URL+"/settings")); strings.Contains(s, "Подставной контур") {
		t.Fatal("в duress-сессии секция decoy не должна показываться")
	}
	resp := mustGet(t, cl, ts.URL+"/decoy")
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("/decoy в duress: статус %d, want 404", resp.StatusCode)
	}
	// POST-маршруты decoy в duress тоже 404 (даже с валидным csrf сессии).
	csrf := grabCSRF(t, cl, ts.URL)
	resp2, err := cl.PostForm(ts.URL+"/decoy/new", url.Values{
		"csrf": {csrf}, "title": {"x"}, "type": {"password"}, "secret": {"y"}, "rotation_days": {"0"},
	})
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusNotFound {
		t.Fatalf("POST /decoy/new в duress: статус %d, want 404", resp2.StatusCode)
	}
}

// TestDecoyEnableOnV2ShowsError: повторное включение уже включённого decoy отражается как ошибка,
// без падения (web-уровень; миграция v1→v2 покрыта в contour).
func TestDecoyEnableOnV2ShowsError(t *testing.T) {
	ts, cl, csrf := decoyTestSession(t, "login-pass", "duress-pass")
	resp, err := cl.PostForm(ts.URL+"/decoy/enable", url.Values{"csrf": {csrf}, "duress": {"whatever"}})
	if err != nil {
		t.Fatal(err)
	}
	b := body(t, resp)
	// EnableDecoy → ErrDecoyExists → повторный рендер настроек с текстом ошибки (не 5xx, не redirect).
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("enable на v2: статус %d", resp.StatusCode)
	}
	if !strings.Contains(b, "already enabled") && !strings.Contains(b, "decoy") && !strings.Contains(b, "Подставной") {
		t.Fatalf("ожидалось сообщение об ошибке включения: %s", b)
	}
}
