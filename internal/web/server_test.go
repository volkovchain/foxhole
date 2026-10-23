package web

import (
	"html"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"foxhole/internal/contour"
	"foxhole/internal/crypto"
	"foxhole/internal/otp"
)

var testKDF = crypto.KDFParams{Time: 1, Memory: 8 * 1024, Threads: 1, KeyLen: 32}

type clock struct{ t time.Time }

func (c *clock) now() time.Time          { return c.t }
func (c *clock) advance(d time.Duration) { c.t = c.t.Add(d) }

func newTestServer(t *testing.T) (*Server, *clock, *contour.Contour) {
	t.Helper()
	c := contour.New(t.TempDir())
	c.Params = testKDF
	clk := &clock{t: time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)}
	s := NewServer(Config{Contour: c, IdleTimeout: 15 * time.Minute, Now: clk.now})
	// Останавливаем сессию (движок чата + его горутины, chain-клиент кошелька) ДО удаления
	// t.TempDir: иначе фоновая персистентность (напр. loopback-эхо → chat.dat) может писать в
	// каталог во время RemoveAll и ронять cleanup («directory not empty»). Cleanup LIFO —
	// зарегистрирован после t.TempDir, поэтому выполняется раньше его удаления.
	t.Cleanup(s.Lock)
	return s, clk, c
}

func newClient(t *testing.T) *http.Client {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	return &http.Client{
		Jar:           jar,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func body(t *testing.T, resp *http.Response) string {
	t.Helper()
	b, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func doLogin(t *testing.T, cl *http.Client, base, pw string) *http.Response {
	t.Helper()
	token := grabToken(t, cl, base+"/")
	resp, err := cl.PostForm(base+"/login", url.Values{"csrf": {token}, "password": {pw}})
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func doSetup(t *testing.T, cl *http.Client, base, login, duress string) {
	t.Helper()
	token := grabToken(t, cl, base+"/")
	resp, err := cl.PostForm(base+"/setup", url.Values{
		"csrf":  {token},
		"login": {login}, "login_confirm": {login},
		"duress": {duress}, "duress_confirm": {duress},
	})
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("setup: status %d, body: %s", resp.StatusCode, body(t, resp))
	}
	resp.Body.Close()
}

var (
	csrfRe = regexp.MustCompile(`name="csrf" value="([0-9a-f]+)"`)
	idRe   = regexp.MustCompile(`/vault/([0-9a-f]{8,})"`)
)

func grabCSRF(t *testing.T, cl *http.Client, base string) string {
	t.Helper()
	return grabToken(t, cl, base+"/vault/new")
}

func grabToken(t *testing.T, cl *http.Client, endpoint string) string {
	t.Helper()
	resp, err := cl.Get(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	m := csrfRe.FindStringSubmatch(body(t, resp))
	if m == nil {
		t.Fatalf("csrf-токен не найден на %s", endpoint)
	}
	return m[1]
}

func TestSetupLoginAndCRUD(t *testing.T) {
	s, _, _ := newTestServer(t)
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	cl := newClient(t)

	// корень показывает setup
	if b := body(t, mustGet(t, cl, ts.URL+"/")); !strings.Contains(b, "Новый контур") {
		t.Fatal("ожидалась страница setup")
	}
	doSetup(t, cl, ts.URL, "login-pass", "duress-pass")

	// вход
	resp := doLogin(t, cl, ts.URL, "login-pass")
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/vault" {
		t.Fatalf("login: status %d loc %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	resp.Body.Close()

	// создаём запись
	csrf := grabCSRF(t, cl, ts.URL)
	resp, err := cl.PostForm(ts.URL+"/vault/new", url.Values{
		"csrf": {csrf}, "title": {"GitHub"}, "type": {"password"},
		"username": {"neo"}, "secret": {"hunter2"}, "rotation_days": {"0"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("create: status %d body %s", resp.StatusCode, body(t, resp))
	}
	resp.Body.Close()

	// список содержит запись
	list := body(t, mustGet(t, cl, ts.URL+"/vault"))
	if !strings.Contains(list, "GitHub") {
		t.Fatalf("список без записи: %s", list)
	}
	m := idRe.FindStringSubmatch(list)
	if m == nil {
		t.Fatal("id записи не найден")
	}

	// карточка показывает секрет
	view := body(t, mustGet(t, cl, ts.URL+"/vault/"+m[1]))
	if !strings.Contains(view, "hunter2") {
		t.Fatalf("карточка без секрета: %s", view)
	}
}

var secretValRe = regexp.MustCompile(`id="secret"[^>]*value="([^"]*)"`)

// TestGeneratePrefill проверяет серверный (без JS) путь генерации: POST /vault/gen
// перерисовывает форму с непустым секретом (не редиректит, не через GET), сохраняет
// прочие поля и целевой Action, показывает оценку энтропии, не ослабляет CSP.
func TestGeneratePrefill(t *testing.T) {
	s, _, _ := newTestServer(t)
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	cl := newClient(t)
	doSetup(t, cl, ts.URL, "login", "duress")
	doLogin(t, cl, ts.URL, "login").Body.Close()
	csrf := grabCSRF(t, cl, ts.URL)

	resp, err := cl.PostForm(ts.URL+"/vault/gen", url.Values{
		"csrf": {csrf}, "title": {"GitHub"}, "type": {"password"},
		"username": {"neo"}, "secret": {""}, "gen_action": {"/vault/new"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("gen: ожидался 200 (перерисовка формы), получен %d", resp.StatusCode)
	}
	if loc := resp.Header.Get("Location"); loc != "" {
		t.Fatalf("gen не должен редиректить, Location=%q", loc)
	}
	// CSP не ослаблена: тот же строгий заголовок, что и на остальных страницах контура.
	if csp := resp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") || !strings.Contains(csp, "script-src 'self'") {
		t.Fatalf("неожиданный CSP: %q", csp)
	}
	page := body(t, resp)

	m := secretValRe.FindStringSubmatch(page)
	if m == nil || m[1] == "" {
		t.Fatalf("секрет не предзаполнен в форме: %s", page)
	}
	// В value спецсимволы (&,<,>,") экранированы html/template — снимаем экранирование
	// перед подсчётом реальной длины секрета.
	secret := html.UnescapeString(m[1])
	if l := len([]rune(secret)); l != 20 { // pwgen.DefaultLength
		t.Errorf("длина сгенерированного секрета %d, ожидалось 20 (raw %q)", l, m[1])
	}
	// Прочие поля сохранены; форма нацелена обратно на создание.
	if !strings.Contains(page, `value="GitHub"`) || !strings.Contains(page, `value="neo"`) {
		t.Error("gen не сохранил введённые поля формы")
	}
	if !strings.Contains(page, `action="/vault/new"`) || !strings.Contains(page, `name="gen_action" value="/vault/new"`) {
		t.Error("gen не сохранил целевой Action формы")
	}
	if !strings.Contains(page, "оценка стойкости") || !strings.Contains(page, "бит") {
		t.Error("gen не показал оценку энтропии")
	}
}

func TestVaultSearchAndTagFilter(t *testing.T) {
	s, _, _ := newTestServer(t)
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	cl := newClient(t)
	doSetup(t, cl, ts.URL, "login", "duress")
	doLogin(t, cl, ts.URL, "login").Body.Close()
	csrf := grabCSRF(t, cl, ts.URL)

	add := func(title, user, tags string) {
		resp, err := cl.PostForm(ts.URL+"/vault/new", url.Values{
			"csrf": {csrf}, "title": {title}, "type": {"password"}, "username": {user},
			"secret": {"s"}, "tags": {tags}, "rotation_days": {"0"},
		})
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	add("GitHub", "neo", "work, git")
	add("AWS", "admin", "work, cloud")
	add("Mail", "me", "personal")

	// без фильтра — все три записи, панель тегов и форма поиска присутствуют
	all := body(t, mustGet(t, cl, ts.URL+"/vault"))
	for _, w := range []string{">GitHub<", ">AWS<", ">Mail<"} {
		if !strings.Contains(all, w) {
			t.Fatalf("в полном списке нет %q", w)
		}
	}
	if !strings.Contains(all, `name="q"`) {
		t.Fatalf("нет формы поиска: %s", all)
	}
	if !strings.Contains(all, `name="tag" value="work"`) {
		t.Fatalf("нет кнопки фильтра по тегу work: %s", all)
	}

	// фильтр по тегу work (POST — тег не уходит в URL) → GitHub и AWS, без Mail; активный чип помечен
	work := body(t, mustPostForm(t, cl, ts.URL+"/vault/search", url.Values{"csrf": {csrf}, "tag": {"work"}}))
	if !strings.Contains(work, ">GitHub<") || !strings.Contains(work, ">AWS<") {
		t.Fatalf("фильтр work должен содержать GitHub и AWS: %s", work)
	}
	if strings.Contains(work, ">Mail<") {
		t.Fatalf("фильтр work не должен содержать Mail: %s", work)
	}
	if !strings.Contains(work, `class="tag active"`) {
		t.Fatalf("активный тег не помечен классом active: %s", work)
	}

	// свободный поиск q=git (POST) → только GitHub
	git := body(t, mustPostForm(t, cl, ts.URL+"/vault/search", url.Values{"csrf": {csrf}, "q": {"git"}}))
	if !strings.Contains(git, ">GitHub<") || strings.Contains(git, ">AWS<") || strings.Contains(git, ">Mail<") {
		t.Fatalf("поиск git должен дать только GitHub: %s", git)
	}

	// несуществующий тег → «Ничего не найдено»
	none := body(t, mustPostForm(t, cl, ts.URL+"/vault/search", url.Values{"csrf": {csrf}, "tag": {"несуществующий"}}))
	if !strings.Contains(none, "Ничего не найдено") {
		t.Fatalf("ожидалось «Ничего не найдено»: %s", none)
	}
	// (исключение секрета из поиска decisively проверено в vault.TestFilter)
}

func TestTOTPCreateAndView(t *testing.T) {
	s, clk, _ := newTestServer(t)
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	cl := newClient(t)
	doSetup(t, cl, ts.URL, "login", "duress")
	doLogin(t, cl, ts.URL, "login").Body.Close()
	csrf := grabCSRF(t, cl, ts.URL)

	const seed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" // "12345678901234567890" в base32

	create := func(title, secret string) string {
		t.Helper()
		resp, err := cl.PostForm(ts.URL+"/vault/new", url.Values{
			"csrf": {csrf}, "title": {title}, "type": {"totp"},
			"secret": {secret}, "rotation_days": {"0"},
		})
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusSeeOther {
			t.Fatalf("create %s: status %d body %s", title, resp.StatusCode, body(t, resp))
		}
		resp.Body.Close()
		// Найти ID только что созданной записи в списке.
		list := body(t, mustGet(t, cl, ts.URL+"/vault"))
		row := regexp.MustCompile(`/vault/([0-9a-f]{8,})">` + regexp.QuoteMeta(title)).FindStringSubmatch(list)
		if row == nil {
			t.Fatalf("id записи %s не найден в списке: %s", title, list)
		}
		return row[1]
	}

	// Запись из голого base32-сида (дефолты SHA1/6/30).
	rawID := create("RawTOTP", seed)
	wantRaw := mustKey(t, seed).Code(clk.t)
	rawView := body(t, mustGet(t, cl, ts.URL+"/vault/"+rawID))
	if !strings.Contains(rawView, wantRaw) {
		t.Fatalf("карточка raw-TOTP без кода %s: %s", wantRaw, rawView)
	}
	if !strings.Contains(rawView, "действует ещё") {
		t.Fatalf("карточка TOTP без остатка времени: %s", rawView)
	}

	// Запись из otpauth://-URI с не-дефолтными параметрами (SHA256/8/30).
	uri := "otpauth://totp/Acme:alice@x?secret=" + seed + "&algorithm=SHA256&digits=8&period=30"
	uriID := create("UriTOTP", uri)
	wantURI := mustKey(t, uri).Code(clk.t)
	if len(wantURI) != 8 {
		t.Fatalf("ожидался 8-значный код, получен %q", wantURI)
	}
	uriView := body(t, mustGet(t, cl, ts.URL+"/vault/"+uriID))
	if !strings.Contains(uriView, wantURI) {
		t.Fatalf("карточка uri-TOTP без кода %s: %s", wantURI, uriView)
	}

	// Инвариант: сид не попадает в поиск (Filter исключает Secret).
	found := body(t, mustPostForm(t, cl, ts.URL+"/vault/search", url.Values{"csrf": {csrf}, "q": {"GEZDGNBV"}}))
	if !strings.Contains(found, "Ничего не найдено") {
		t.Fatalf("поиск по сиду не должен ничего находить: %s", found)
	}

	// Невалидный сид → форма с ошибкой, не 500 и не редирект.
	resp, err := cl.PostForm(ts.URL+"/vault/new", url.Values{
		"csrf": {csrf}, "title": {"Bad"}, "type": {"totp"},
		"secret": {"это-не-base32-!!!"}, "rotation_days": {"0"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("битый сид: ожидался 200 с формой, получен %d", resp.StatusCode)
	}
	if b := body(t, resp); !strings.Contains(b, "неверный TOTP-сид") {
		t.Fatalf("нет сообщения об ошибке сида: %s", b)
	}
}

func mustKey(t *testing.T, input string) otp.Key {
	t.Helper()
	k, err := otp.Parse(input)
	if err != nil {
		t.Fatalf("otp.Parse(%q): %v", input, err)
	}
	return k
}

func TestAuthGate(t *testing.T) {
	s, _, c := newTestServer(t)
	if err := c.Init([]byte("login"), []byte("duress")); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	cl := newClient(t)

	resp := mustGet(t, cl, ts.URL+"/vault")
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/" {
		t.Fatalf("неавторизованный /vault: status %d loc %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	resp.Body.Close()
}

func TestSecurityHeaders(t *testing.T) {
	s, _, _ := newTestServer(t)
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()

	resp := mustGet(t, newClient(t), ts.URL+"/")
	defer resp.Body.Close()
	csp := resp.Header.Get("Content-Security-Policy")
	if !strings.Contains(csp, "default-src 'none'") {
		t.Fatalf("CSP не строгий: %q", csp)
	}
	if strings.Contains(csp, "script-src") || strings.Contains(csp, "unsafe-inline") {
		t.Fatalf("CSP допускает скрипты/inline: %q", csp)
	}
	if resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("нет X-Content-Type-Options: nosniff")
	}
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("нет Cache-Control: no-store")
	}
}

func TestRequestBodyLimit(t *testing.T) {
	s, _, _ := newTestServer(t)
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()

	body := "csrf=x&login=" + strings.Repeat("a", maxRequestBody)
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/setup", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("status=%d, want %d", resp.StatusCode, http.StatusRequestEntityTooLarge)
	}
}

func TestCSRFRejected(t *testing.T) {
	s, _, _ := newTestServer(t)
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	cl := newClient(t)
	doSetup(t, cl, ts.URL, "login", "duress")
	doLogin(t, cl, ts.URL, "login").Body.Close()

	// POST без csrf → 403
	resp, err := cl.PostForm(ts.URL+"/vault/new", url.Values{"title": {"X"}, "secret": {"y"}})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("ожидался 403 без csrf, получено %d", resp.StatusCode)
	}
}

func TestPreAuthCSRFRejected(t *testing.T) {
	s, _, c := newTestServer(t)
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	cl := newClient(t)
	token := grabToken(t, cl, ts.URL+"/")
	invalid, err := cl.PostForm(ts.URL+"/setup", url.Values{"csrf": {token}})
	if err != nil {
		t.Fatal(err)
	}
	invalidBody := body(t, invalid)
	if !strings.Contains(invalidBody, `name="csrf" value="`+token+`"`) {
		t.Fatal("setup-форма после validation error потеряла pre-auth CSRF")
	}

	resp, err := cl.PostForm(ts.URL+"/setup", url.Values{
		"login": {"login"}, "login_confirm": {"login"},
		"duress": {"duress"}, "duress_confirm": {"duress"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("setup без csrf: status=%d", resp.StatusCode)
	}
	resp.Body.Close()
	if c.Exists() {
		t.Fatal("setup без csrf не должен создавать контур")
	}

	if err := c.Init([]byte("login"), []byte("duress")); err != nil {
		t.Fatal(err)
	}
	resp, err = cl.PostForm(ts.URL+"/login", url.Values{"password": {"duress"}})
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("login без csrf: status=%d", resp.StatusCode)
	}
	resp.Body.Close()
	sess, outcome, err := c.Unlock([]byte("login"))
	if err != nil || outcome != contour.Normal {
		t.Fatalf("cross-origin duress должен быть отклонён: outcome=%v err=%v", outcome, err)
	}
	sess.Close()
}

func TestDuressWipesAndReincarnates(t *testing.T) {
	s, clk, c := newTestServer(t)
	if err := c.Init([]byte("login"), []byte("duress")); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()

	// обычный вход + добавление записи
	cl1 := newClient(t)
	doLogin(t, cl1, ts.URL, "login").Body.Close()
	csrf := grabCSRF(t, cl1, ts.URL)
	resp, err := cl1.PostForm(ts.URL+"/vault/new", url.Values{
		"csrf": {csrf}, "title": {"Secret"}, "type": {"password"}, "secret": {"top"}, "rotation_days": {"0"},
	})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	// duress-вход в новой сессии → пустой сейф
	cl2 := newClient(t)
	dresp := doLogin(t, cl2, ts.URL, "duress")
	if dresp.StatusCode != http.StatusSeeOther {
		t.Fatalf("duress login: status %d", dresp.StatusCode)
	}
	dresp.Body.Close()
	list := body(t, mustGet(t, cl2, ts.URL+"/vault"))
	if strings.Contains(list, "Secret") {
		t.Fatal("подменный сейф не пуст — duress не сработал")
	}
	if !strings.Contains(list, "пуст") {
		t.Fatalf("ожидался пустой сейф, получено: %s", list)
	}

	// исходный пароль входа больше не действует
	cl3 := newClient(t)
	bad := doLogin(t, cl3, ts.URL, "login")
	bb := body(t, bad)
	if bad.StatusCode == http.StatusSeeOther {
		t.Fatal("исходный login сработал после duress — контур не уничтожен")
	}
	if !strings.Contains(bb, "неверный пароль") {
		t.Fatalf("ожидалась ошибка входа, получено: %s", bb)
	}

	// после неверной попытки сдвигаем часы за backoff и входим duress-паролём (теперь это login)
	clk.advance(3 * time.Second)
	cl4 := newClient(t)
	again := doLogin(t, cl4, ts.URL, "duress")
	if again.StatusCode != http.StatusSeeOther {
		t.Fatalf("повторный вход duress-паролём: status %d body %s", again.StatusCode, body(t, again))
	}
	again.Body.Close()
}

func TestIdleLock(t *testing.T) {
	s, clk, c := newTestServer(t)
	if err := c.Init([]byte("login"), []byte("duress")); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	cl := newClient(t)
	doLogin(t, cl, ts.URL, "login").Body.Close()

	if resp := mustGet(t, cl, ts.URL+"/vault"); resp.StatusCode != http.StatusOK {
		t.Fatalf("до простоя /vault: %d", resp.StatusCode)
	}
	clk.advance(16 * time.Minute) // > idle 15m
	resp := mustGet(t, cl, ts.URL+"/vault")
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/" {
		t.Fatalf("после простоя ожидался редирект на /, получено %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	resp.Body.Close()
}

func TestLoginBackoff(t *testing.T) {
	s, clk, c := newTestServer(t)
	if err := c.Init([]byte("login"), []byte("duress")); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	cl := newClient(t)

	// неверная попытка → ставит lockUntil
	wrong := doLogin(t, cl, ts.URL, "nope")
	wrongBody := body(t, wrong)
	if !strings.Contains(wrongBody, "неверный пароль") {
		t.Fatal("ожидалась ошибка пароля")
	}
	if csrfRe.FindStringSubmatch(wrongBody) == nil {
		t.Fatal("login-форма после ошибки потеряла pre-auth CSRF")
	}
	// корректный пароль, но в окне backoff (часы заморожены) → блок
	blocked := doLogin(t, cl, ts.URL, "login")
	if bb := body(t, blocked); !strings.Contains(bb, "слишком много попыток") {
		t.Fatalf("ожидалась блокировка backoff, получено: %s", bb)
	}
	// сдвигаем часы за окно → вход проходит
	clk.advance(5 * time.Second)
	ok := doLogin(t, cl, ts.URL, "login")
	if ok.StatusCode != http.StatusSeeOther {
		t.Fatalf("после backoff вход не прошёл: %d", ok.StatusCode)
	}
	ok.Body.Close()
}

func TestConcurrentLoginSerializedBeforeBackoffCheck(t *testing.T) {
	s, _, c := newTestServer(t)
	if err := c.Init([]byte("login"), []byte("duress")); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	cl := newClient(t)
	token := grabToken(t, cl, ts.URL+"/")

	// Удерживаем gate, чтобы оба запроса гарантированно дошли до одной очереди до первого KDF.
	s.loginMu.Lock()
	var wg sync.WaitGroup
	bodies := make(chan string, 2)
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := cl.PostForm(ts.URL+"/login", url.Values{"csrf": {token}, "password": {"wrong"}})
			if err != nil {
				bodies <- err.Error()
				return
			}
			b, readErr := io.ReadAll(resp.Body)
			resp.Body.Close()
			if readErr != nil {
				bodies <- readErr.Error()
				return
			}
			bodies <- string(b)
		}()
	}
	time.Sleep(20 * time.Millisecond)
	s.loginMu.Unlock()
	wg.Wait()
	close(bodies)

	wrong, blocked := 0, 0
	for b := range bodies {
		if strings.Contains(b, "неверный пароль") {
			wrong++
		}
		if strings.Contains(b, "слишком много попыток") {
			blocked++
		}
	}
	if wrong != 1 || blocked != 1 {
		t.Fatalf("ожидалась одна KDF-попытка и один backoff: wrong=%d blocked=%d", wrong, blocked)
	}
}

func mustGet(t *testing.T, cl *http.Client, u string) *http.Response {
	t.Helper()
	resp, err := cl.Get(u)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

// mustPostForm отправляет POST-форму (без следования редиректу — как newClient) и возвращает
// ответ. Используется там, где поиск/фильтр переехали с GET-query на POST (запрос не в URL).
func mustPostForm(t *testing.T, cl *http.Client, u string, form url.Values) *http.Response {
	t.Helper()
	resp, err := cl.PostForm(u, form)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}
