package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"foxhole/internal/chat"
	"foxhole/internal/contour"
)

var acctRe = regexp.MustCompile(`name="account" value="([0-9a-f]{8,})"`)

// openConv открывает диалог с peer (POST /chat/start) и возвращает непрозрачный токен диалога из
// Location редиректа (/chat?c=<token>). Это единственный способ получить URL диалога — JID в него
// не входит, сервер резолвит токен в JID только у себя.
func openConv(t *testing.T, cl *http.Client, base, csrf, accID, peer string) string {
	t.Helper()
	resp, err := cl.PostForm(base+"/chat/start", url.Values{"csrf": {csrf}, "account": {accID}, "peer": {peer}})
	if err != nil {
		t.Fatal(err)
	}
	loc := resp.Header.Get("Location")
	resp.Body.Close()
	tok := strings.TrimPrefix(loc, "/chat?c=")
	if tok == "" || strings.ContainsAny(tok, "/?&") {
		t.Fatalf("не удалось открыть диалог с %s: Location=%q", peer, loc)
	}
	return tok
}

func TestChatFlow(t *testing.T) {
	s, _, _ := newTestServer(t)
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	cl := newClient(t)
	doSetup(t, cl, ts.URL, "login", "duress")
	doLogin(t, cl, ts.URL, "login").Body.Close()

	csrf := grabCSRF(t, cl, ts.URL)

	// добавить XMPP-учётку
	resp, err := cl.PostForm(ts.URL+"/chat/account", url.Values{
		"csrf": {csrf}, "jid": {"me@jabber.example"}, "password": {"p"},
		"port": {"5222"}, "use_tor": {"1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	// управление учётками теперь в Настройках, а не на «горячем» экране чата
	settingsPage := body(t, mustGet(t, cl, ts.URL+"/settings"))
	if !strings.Contains(settingsPage, "me@jabber.example") {
		t.Fatalf("учётка не показана в Настройках: %s", settingsPage)
	}
	m := acctRe.FindStringSubmatch(settingsPage)
	if m == nil {
		t.Fatal("id учётки не найден в Настройках")
	}
	accID := m[1]

	// подключить (loopback-транспорт по умолчанию)
	resp, err = cl.PostForm(ts.URL+"/chat/connect", url.Values{"csrf": {csrf}, "account": {accID}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if cp := body(t, mustGet(t, cl, ts.URL+"/chat")); !strings.Contains(cp, "подключено") {
		t.Fatalf("ожидался статус «подключено»: %s", cp)
	}

	// отправить сообщение собеседнику
	peer := "bob@jabber.example"
	resp, err = cl.PostForm(ts.URL+"/chat/send", url.Values{
		"csrf": {csrf}, "account": {accID}, "peer": {peer}, "body": {"привет"},
	})
	if err != nil {
		t.Fatal(err)
	}
	// no-JS отправка редиректит на токенизированный URL диалога (JID в URL не попадает).
	loc := resp.Header.Get("Location")
	resp.Body.Close()
	if !strings.HasPrefix(loc, "/chat?c=") {
		t.Fatalf("send должен редиректить на /chat?c=…, получили %q", loc)
	}

	// в треде должны появиться исходящее и loopback-эхо (входящее)
	threadURLStr := ts.URL + loc
	deadline := time.Now().Add(2 * time.Second)
	for {
		tb := body(t, mustGet(t, cl, threadURLStr))
		if strings.Contains(tb, "привет") && strings.Contains(tb, "↩ привет") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("эхо не появилось в треде: %s", tb)
		}
		time.Sleep(15 * time.Millisecond)
	}
}

// fakeSecure — транспорт, реализующий chat.Securable, для проверки OTR-UI без реального OTR.
type fakeSecure struct {
	mu          sync.Mutex
	ch          chan chat.IncomingMessage
	active      bool
	starts      int
	ends        int
	smp         chat.SMPStatus
	smpQuestion string
	smpStarted  bool
	smpAnswered bool
	smpAborted  bool
}

func (f *fakeSecure) Connect(context.Context) (<-chan chat.IncomingMessage, error) {
	f.ch = make(chan chat.IncomingMessage, 8)
	return f.ch, nil
}
func (f *fakeSecure) Send(context.Context, string, string) error { return nil }
func (f *fakeSecure) Close() error {
	if f.ch != nil {
		close(f.ch)
	}
	return nil
}
func (f *fakeSecure) StartSecure(context.Context, string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.starts++
	f.active = true
	return nil
}
func (f *fakeSecure) EndSecure(context.Context, string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ends++
	f.active = false
	return nil
}
func (f *fakeSecure) SecurityState(string) chat.SecurityState {
	f.mu.Lock()
	defer f.mu.Unlock()
	st := chat.SecurityState{
		Supported: true, Active: f.active, OurFingerprint: strings.Repeat("ab", 20),
		SMP: f.smp, SMPQuestion: f.smpQuestion,
	}
	if f.active {
		st.TheirFingerprint = strings.Repeat("cd", 20)
	}
	return st
}
func (f *fakeSecure) StartSMP(_ context.Context, _, question, _ string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.smpStarted = true
	f.smpQuestion = question
	f.smp = chat.SMPInProgress
	return nil
}
func (f *fakeSecure) ProvideSMPSecret(_ context.Context, _, _ string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.smpAnswered = true
	return nil
}
func (f *fakeSecure) AbortSMP(_ context.Context, _ string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.smpAborted = true
	f.smp = chat.SMPNone
	return nil
}

// TestChatOTRUI проверяет весь путь HTTP→движок→Securable→шаблон: индикатор шифрования,
// форматирование отпечатка, кнопки старт/стоп переключают состояние.
func TestChatOTRUI(t *testing.T) {
	fake := &fakeSecure{}
	c := contour.New(t.TempDir())
	c.Params = testKDF
	clk := &clock{t: time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)}
	s := NewServer(Config{
		Contour: c, IdleTimeout: 15 * time.Minute, Now: clk.now,
		ChatTransport: func(chat.Account) (chat.Transport, error) { return fake, nil },
	})
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	cl := newClient(t)
	doSetup(t, cl, ts.URL, "login", "duress")
	doLogin(t, cl, ts.URL, "login").Body.Close()
	csrf := grabCSRF(t, cl, ts.URL)

	cl.PostForm(ts.URL+"/chat/account", url.Values{"csrf": {csrf}, "jid": {"me@x"}, "password": {"p"}})
	accID := acctRe.FindStringSubmatch(body(t, mustGet(t, cl, ts.URL+"/settings")))[1]
	cl.PostForm(ts.URL+"/chat/connect", url.Values{"csrf": {csrf}, "account": {accID}})

	peer := "bob@x"
	threadURLStr := ts.URL + "/chat?c=" + openConv(t, cl, ts.URL, csrf, accID, peer)

	// До старта: «Без шифрования», наш отпечаток отформатирован в верхнем регистре блоками.
	tb := body(t, mustGet(t, cl, threadURLStr))
	if !strings.Contains(tb, "Без шифрования") || !strings.Contains(tb, "начать шифрование") {
		t.Fatalf("ожидался индикатор «Без шифрования» с кнопкой старта: %s", tb)
	}
	if !strings.Contains(tb, "ABABABAB ABABABAB") {
		t.Fatalf("наш отпечаток не отформатирован (fpr): %s", tb)
	}

	// Старт OTR.
	cl.PostForm(ts.URL+"/chat/otr/start", url.Values{"csrf": {csrf}, "account": {accID}, "peer": {peer}})
	tb = body(t, mustGet(t, cl, threadURLStr))
	if !strings.Contains(tb, "Зашифровано (OTR)") || !strings.Contains(tb, "завершить шифрование") {
		t.Fatalf("ожидался индикатор «Зашифровано» после старта: %s", tb)
	}
	if !strings.Contains(tb, "CDCDCDCD") {
		t.Fatalf("отпечаток собеседника не показан: %s", tb)
	}

	// SMP: при активном OTR доступна проверка личности; старт вызывает StartSMP.
	if !strings.Contains(tb, "Подтвердить личность") {
		t.Fatalf("нет формы SMP при активном OTR: %s", tb)
	}
	cl.PostForm(ts.URL+"/chat/otr/smp/start", url.Values{
		"csrf": {csrf}, "account": {accID}, "peer": {peer}, "question": {"город?"}, "secret": {"одесса"},
	})
	fake.mu.Lock()
	smpStarted, smpQ := fake.smpStarted, fake.smpQuestion
	fake.smp = chat.SMPSuccess
	fake.mu.Unlock()
	if !smpStarted || smpQ != "город?" {
		t.Errorf("StartSMP вызван неверно: started=%v question=%q", smpStarted, smpQ)
	}
	if tb = body(t, mustGet(t, cl, threadURLStr)); !strings.Contains(tb, "Личность подтверждена") {
		t.Fatalf("нет индикатора подтверждённой личности: %s", tb)
	}

	// Входящий SMP-запрос: показать вопрос и форму ответа; ответ вызывает ProvideSMPSecret.
	fake.mu.Lock()
	fake.smp = chat.SMPAwaitingSecret
	fake.smpQuestion = "девичья фамилия?"
	fake.mu.Unlock()
	tb = body(t, mustGet(t, cl, threadURLStr))
	if !strings.Contains(tb, "девичья фамилия?") || !strings.Contains(tb, "/chat/otr/smp/answer") {
		t.Fatalf("нет формы ответа на SMP-запрос: %s", tb)
	}
	cl.PostForm(ts.URL+"/chat/otr/smp/answer", url.Values{
		"csrf": {csrf}, "account": {accID}, "peer": {peer}, "secret": {"smith"},
	})
	fake.mu.Lock()
	answered := fake.smpAnswered
	fake.smp = chat.SMPNone
	fake.mu.Unlock()
	if !answered {
		t.Error("ProvideSMPSecret не вызван")
	}

	// Завершение OTR.
	cl.PostForm(ts.URL+"/chat/otr/end", url.Values{"csrf": {csrf}, "account": {accID}, "peer": {peer}})
	tb = body(t, mustGet(t, cl, threadURLStr))
	if !strings.Contains(tb, "Без шифрования") {
		t.Fatalf("ожидался возврат к «Без шифрования» после завершения: %s", tb)
	}

	fake.mu.Lock()
	starts, ends := fake.starts, fake.ends
	fake.mu.Unlock()
	if starts != 1 || ends != 1 {
		t.Errorf("ожидалось starts=1 ends=1, получили starts=%d ends=%d", starts, ends)
	}
}

// fakeRoster — транспорт с chat.Roster для проверки UI контактов.
type fakeRoster struct {
	mu                               sync.Mutex
	ch                               chan chat.IncomingMessage
	contacts                         []chat.Contact
	pending                          []string
	added, removed, approved, denied []string
}

func (f *fakeRoster) Connect(context.Context) (<-chan chat.IncomingMessage, error) {
	f.ch = make(chan chat.IncomingMessage, 8)
	return f.ch, nil
}
func (f *fakeRoster) Send(context.Context, string, string) error { return nil }
func (f *fakeRoster) Close() error {
	if f.ch != nil {
		close(f.ch)
	}
	return nil
}
func (f *fakeRoster) Contacts() []chat.Contact {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]chat.Contact(nil), f.contacts...)
}
func (f *fakeRoster) PendingRequests() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.pending...)
}
func (f *fakeRoster) AddContact(_ context.Context, jid, _ string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.added = append(f.added, jid)
	return nil
}
func (f *fakeRoster) RemoveContact(_ context.Context, jid string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.removed = append(f.removed, jid)
	return nil
}
func (f *fakeRoster) Approve(_ context.Context, jid string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.approved = append(f.approved, jid)
	return nil
}
func (f *fakeRoster) Deny(_ context.Context, jid string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.denied = append(f.denied, jid)
	return nil
}

// TestChatContactsUI проверяет путь HTTP→движок→Roster→шаблон: список контактов с presence,
// входящие запросы (принять/отклонить), добавление/удаление.
func TestChatContactsUI(t *testing.T) {
	fake := &fakeRoster{
		contacts: []chat.Contact{{JID: "carol@x", Name: "Carol", Subscription: "both", Online: true}},
		pending:  []string{"dave@x"},
	}
	c := contour.New(t.TempDir())
	c.Params = testKDF
	clk := &clock{t: time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)}
	s := NewServer(Config{
		Contour: c, IdleTimeout: 15 * time.Minute, Now: clk.now,
		ChatTransport: func(chat.Account) (chat.Transport, error) { return fake, nil },
	})
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	cl := newClient(t)
	doSetup(t, cl, ts.URL, "login", "duress")
	doLogin(t, cl, ts.URL, "login").Body.Close()
	csrf := grabCSRF(t, cl, ts.URL)

	cl.PostForm(ts.URL+"/chat/account", url.Values{"csrf": {csrf}, "jid": {"me@x"}, "password": {"p"}})
	accID := acctRe.FindStringSubmatch(body(t, mustGet(t, cl, ts.URL+"/settings")))[1]
	cl.PostForm(ts.URL+"/chat/connect", url.Values{"csrf": {csrf}, "account": {accID}})

	page := body(t, mustGet(t, cl, ts.URL+"/chat"))
	if !strings.Contains(page, "Carol") {
		t.Fatalf("контакт Carol не показан: %s", page)
	}
	if !strings.Contains(page, "dave@x") || !strings.Contains(page, "принять") {
		t.Fatalf("входящий запрос dave@x не показан: %s", page)
	}

	cl.PostForm(ts.URL+"/chat/contact/add", url.Values{"csrf": {csrf}, "account": {accID}, "jid": {"erin@x"}, "name": {"Erin"}})
	cl.PostForm(ts.URL+"/chat/contact/approve", url.Values{"csrf": {csrf}, "account": {accID}, "jid": {"dave@x"}})
	cl.PostForm(ts.URL+"/chat/contact/remove", url.Values{"csrf": {csrf}, "account": {accID}, "jid": {"carol@x"}})

	fake.mu.Lock()
	defer fake.mu.Unlock()
	if len(fake.added) != 1 || fake.added[0] != "erin@x" {
		t.Errorf("AddContact не вызван корректно: %v", fake.added)
	}
	if len(fake.approved) != 1 || fake.approved[0] != "dave@x" {
		t.Errorf("Approve не вызван корректно: %v", fake.approved)
	}
	if len(fake.removed) != 1 || fake.removed[0] != "carol@x" {
		t.Errorf("RemoveContact не вызван корректно: %v", fake.removed)
	}
}

// fakeNotifier — транспорт с chat.SelfNotifier для проверки сетевого пути напоминаний.
type fakeNotifier struct {
	mu     sync.Mutex
	ch     chan chat.IncomingMessage
	bodies []string
}

func (f *fakeNotifier) Connect(context.Context) (<-chan chat.IncomingMessage, error) {
	f.ch = make(chan chat.IncomingMessage, 8)
	return f.ch, nil
}
func (f *fakeNotifier) Send(context.Context, string, string) error { return nil }
func (f *fakeNotifier) Close() error {
	if f.ch != nil {
		close(f.ch)
	}
	return nil
}
func (f *fakeNotifier) NotifySelf(_ context.Context, body string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.bodies = append(f.bodies, body)
	return nil
}

// loginAddConnect выполняет setup→login, добавляет XMPP-учётку и подключает её, возвращая
// клиент, CSRF, ID учётки и её JID.
func loginAddConnect(t *testing.T, ts *httptest.Server, jid string) (*http.Client, string, string) {
	t.Helper()
	cl := newClient(t)
	doSetup(t, cl, ts.URL, "login", "duress")
	doLogin(t, cl, ts.URL, "login").Body.Close()
	csrf := grabCSRF(t, cl, ts.URL)
	cl.PostForm(ts.URL+"/chat/account", url.Values{"csrf": {csrf}, "jid": {jid}, "password": {"p"}})
	accID := acctRe.FindStringSubmatch(body(t, mustGet(t, cl, ts.URL+"/settings")))[1]
	cl.PostForm(ts.URL+"/chat/connect", url.Values{"csrf": {csrf}, "account": {accID}})
	return cl, csrf, accID
}

// addOverdueRecord создаёт запись сейфа с суточным периодом ротации (станет просроченной после
// сдвига часов на сутки+).
func addOverdueRecord(t *testing.T, cl *http.Client, base, csrf, title string) {
	t.Helper()
	resp, err := cl.PostForm(base+"/vault/new", url.Values{
		"csrf": {csrf}, "title": {title}, "type": {"password"}, "secret": {"s"}, "rotation_days": {"1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
}

// TestRotationReminderLocal — фоновая проверка пишет напоминание в тред «с собой» (локально,
// без сети), и повторный вызов в пределах антиспам-интервала не дублирует его.
func TestRotationReminderLocal(t *testing.T) {
	c := contour.New(t.TempDir())
	c.Params = testKDF
	clk := &clock{t: time.Date(2026, 6, 28, 12, 0, 0, 0, time.UTC)}
	// idle большой, чтобы сдвиг часов не закрыл сессию; loopback не умеет NotifySelf (сеть выкл).
	s := NewServer(Config{Contour: c, IdleTimeout: 1000 * time.Hour, Now: clk.now})
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()

	selfJID := "me@jabber.example"
	cl, csrf, accID := loginAddConnect(t, ts, selfJID)
	addOverdueRecord(t, cl, ts.URL, csrf, "GitHub-rot")

	clk.advance(48 * time.Hour) // ротация просрочена на сутки

	s.CheckRotations()
	s.CheckRotations() // второй вызов — должен быть подавлен антиспамом

	threadURLStr := ts.URL + "/chat?c=" + openConv(t, cl, ts.URL, csrf, accID, selfJID)
	tb := body(t, mustGet(t, cl, threadURLStr))
	if !strings.Contains(tb, "Напоминание о ротации") || !strings.Contains(tb, "GitHub-rot") {
		t.Fatalf("в треде «с собой» нет напоминания: %s", tb)
	}
	if !strings.Contains(tb, "Просрочено") {
		t.Fatalf("ожидалась пометка «Просрочено»: %s", tb)
	}
	// Считаем только внутри самого треда: на едином экране чата тот же текст ещё
	// раз появляется в списке слева как превью последнего сообщения диалога.
	threadPart := tb
	if i := strings.Index(tb, `class="thread"`); i >= 0 {
		threadPart = tb[i:]
	}
	if n := strings.Count(threadPart, "Напоминание о ротации"); n != 1 {
		t.Fatalf("ожидалось ровно одно напоминание (антиспам), найдено %d", n)
	}
}

// TestRotationReminderXMPP — при включённом RotationNotifyXMPP напоминание дополнительно уходит
// по сети через NotifySelf (плюс остаётся локально в треде).
func TestRotationReminderXMPP(t *testing.T) {
	fake := &fakeNotifier{}
	c := contour.New(t.TempDir())
	c.Params = testKDF
	clk := &clock{t: time.Date(2026, 6, 28, 12, 0, 0, 0, time.UTC)}
	s := NewServer(Config{
		Contour: c, IdleTimeout: 1000 * time.Hour, Now: clk.now,
		ChatTransport:      func(chat.Account) (chat.Transport, error) { return fake, nil },
		RotationNotifyXMPP: true,
	})
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()

	cl, csrf, _ := loginAddConnect(t, ts, "me@x")
	addOverdueRecord(t, cl, ts.URL, csrf, "AWS-rot")

	clk.advance(48 * time.Hour)
	s.CheckRotations()

	// NotifySelf вызван ровно один раз с минимальным телом, содержащим название записи.
	deadline := time.Now().Add(time.Second)
	for {
		fake.mu.Lock()
		bodies := append([]string(nil), fake.bodies...)
		fake.mu.Unlock()
		if len(bodies) == 1 {
			if !strings.Contains(bodies[0], "AWS-rot") || !strings.Contains(bodies[0], "Напоминание о ротации") {
				t.Fatalf("сетевое тело напоминания неожиданно: %q", bodies[0])
			}
			if strings.Contains(bodies[0], "secret") || strings.Contains(bodies[0], "\"s\"") {
				t.Fatalf("в теле не должно быть секрета: %q", bodies[0])
			}
			break
		}
		if len(bodies) > 1 {
			t.Fatalf("ожидался один сетевой вызов, получено %d: %v", len(bodies), bodies)
		}
		if time.Now().After(deadline) {
			t.Fatal("NotifySelf не вызван за отведённое время")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// fakeGroup — транспорт с chat.GroupChat для проверки UI групповых чатов (MUC).
type fakeGroup struct {
	mu       sync.Mutex
	ch       chan chat.IncomingMessage
	joined   map[string]string // room → nick
	left     []string
	sent     []string // "room|body"
	subjects []string // "room|subject"
	occ      map[string][]chat.Occupant
	subj     map[string]string
}

func newWebFakeGroup() *fakeGroup {
	return &fakeGroup{joined: map[string]string{}, occ: map[string][]chat.Occupant{}, subj: map[string]string{}}
}

func (f *fakeGroup) Connect(context.Context) (<-chan chat.IncomingMessage, error) {
	f.ch = make(chan chat.IncomingMessage, 8)
	return f.ch, nil
}
func (f *fakeGroup) Send(context.Context, string, string) error { return nil }
func (f *fakeGroup) Close() error {
	if f.ch != nil {
		close(f.ch)
	}
	return nil
}
func (f *fakeGroup) JoinRoom(_ context.Context, room, nick string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.joined[room] = nick
	return nil
}
func (f *fakeGroup) LeaveRoom(_ context.Context, room string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.left = append(f.left, room)
	return nil
}
func (f *fakeGroup) SendRoom(_ context.Context, room, body string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sent = append(f.sent, room+"|"+body)
	return nil
}
func (f *fakeGroup) SetSubject(_ context.Context, room, subject string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.subjects = append(f.subjects, room+"|"+subject)
	f.subj[room] = subject
	return nil
}
func (f *fakeGroup) Occupants(room string) []chat.Occupant {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.occ[room]
}
func (f *fakeGroup) Subject(room string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.subj[room]
}

// TestChatRoomsUI проверяет путь HTTP→движок→GroupChat→шаблон: заход в комнату, список комнат,
// страница комнаты (тема/участники/сообщения), отправка, смена темы, входящее групповое, выход.
func TestChatRoomsUI(t *testing.T) {
	fake := newWebFakeGroup()
	fake.occ["team@conf.x"] = []chat.Occupant{{Nick: "me", Self: true}, {Nick: "morpheus", Role: "moderator"}}
	c := contour.New(t.TempDir())
	c.Params = testKDF
	clk := &clock{t: time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)}
	s := NewServer(Config{
		Contour: c, IdleTimeout: 15 * time.Minute, Now: clk.now,
		ChatTransport: func(chat.Account) (chat.Transport, error) { return fake, nil },
	})
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	cl, csrf, accID := loginAddConnect(t, ts, "me@x")

	// Заход в комнату → делегирован транспорту и персистнут.
	room := "team@conf.x"
	resp, err := cl.PostForm(ts.URL+"/chat/room/join", url.Values{
		"csrf": {csrf}, "account": {accID}, "room": {room}, "nick": {"me"},
	})
	if err != nil {
		t.Fatal(err)
	}
	joinLoc := resp.Header.Get("Location") // успешный заход → токенизированный /chat?c=<token> комнаты
	resp.Body.Close()
	if !strings.HasPrefix(joinLoc, "/chat?c=") {
		t.Fatalf("заход в комнату должен редиректить на /chat?c=…, получили %q", joinLoc)
	}
	fake.mu.Lock()
	if fake.joined[room] != "me" {
		t.Fatalf("JoinRoom не делегирован: %+v", fake.joined)
	}
	fake.mu.Unlock()

	// /chat показывает комнату в секции «Комнаты».
	page := body(t, mustGet(t, cl, ts.URL+"/chat"))
	if !strings.Contains(page, "Комнаты") || !strings.Contains(page, room) {
		t.Fatalf("комната не показана на /chat: %s", page)
	}

	// Страница комнаты: участники, индикатор «без E2E».
	roomURLStr := ts.URL + joinLoc
	rb := body(t, mustGet(t, cl, roomURLStr))
	if !strings.Contains(rb, "morpheus") || !strings.Contains(rb, "Участники") {
		t.Fatalf("участники не показаны: %s", rb)
	}
	if !strings.Contains(rb, "НЕ шифруются") {
		t.Fatalf("нет предупреждения об отсутствии E2E: %s", rb)
	}

	// Отправка в комнату → делегирована (локально в историю не пишется).
	cl.PostForm(ts.URL+"/chat/room/send", url.Values{"csrf": {csrf}, "account": {accID}, "room": {room}, "body": {"всем привет"}})
	fake.mu.Lock()
	sentOK := len(fake.sent) == 1 && fake.sent[0] == room+"|всем привет"
	fake.mu.Unlock()
	if !sentOK {
		t.Fatalf("SendRoom не делегирован: %+v", fake.sent)
	}

	// Смена темы → делегирована.
	cl.PostForm(ts.URL+"/chat/room/subject", url.Values{"csrf": {csrf}, "account": {accID}, "room": {room}, "subject": {"спринт"}})
	fake.mu.Lock()
	subjOK := len(fake.subjects) == 1 && fake.subjects[0] == room+"|спринт"
	fake.mu.Unlock()
	if !subjOK {
		t.Fatalf("SetSubject не делегирован: %+v", fake.subjects)
	}

	// Входящее групповое сообщение через канал → появляется в треде комнаты с ником.
	fake.ch <- chat.IncomingMessage{Peer: room, Body: "ответ морфеуса", Nick: "morpheus", Room: true}
	deadline := time.Now().Add(2 * time.Second)
	for {
		rb = body(t, mustGet(t, cl, roomURLStr))
		if strings.Contains(rb, "ответ морфеуса") && strings.Contains(rb, "morpheus") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("входящее групповое не появилось: %s", rb)
		}
		time.Sleep(15 * time.Millisecond)
	}
	// Строгий CSP без скриптов на странице комнаты.
	if csp := mustGet(t, cl, roomURLStr).Header.Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") {
		t.Fatalf("CSP ослаблен на странице комнаты: %q", csp)
	}

	// Выход из комнаты → делегирован, комната исчезает из /chat.
	cl.PostForm(ts.URL+"/chat/room/leave", url.Values{"csrf": {csrf}, "account": {accID}, "room": {room}})
	fake.mu.Lock()
	leftOK := len(fake.left) == 1 && fake.left[0] == room
	fake.mu.Unlock()
	if !leftOK {
		t.Fatalf("LeaveRoom не делегирован: %+v", fake.left)
	}
	page = body(t, mustGet(t, cl, ts.URL+"/chat"))
	if strings.Contains(page, "team@conf.x") {
		t.Fatalf("комната осталась после выхода: %s", page)
	}
}

// TestChatSingleScreen проверяет каркас единого экрана: /chat без выбора — только список
// (плейсхолдер основной панели), а /chat?peer=… рендерит список И открытый тред вместе,
// без ухода с экрана чата. No-JS: переключение — обычные ссылки на /chat?…
func TestChatSingleScreen(t *testing.T) {
	fake := &fakeRoster{
		contacts: []chat.Contact{{JID: "carol@x", Name: "Carol", Subscription: "both", Online: true}},
	}
	c := contour.New(t.TempDir())
	c.Params = testKDF
	clk := &clock{t: time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)}
	s := NewServer(Config{
		Contour: c, IdleTimeout: 15 * time.Minute, Now: clk.now,
		ChatTransport: func(chat.Account) (chat.Transport, error) { return fake, nil },
	})
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	cl := newClient(t)
	doSetup(t, cl, ts.URL, "login", "duress")
	doLogin(t, cl, ts.URL, "login").Body.Close()
	csrf := grabCSRF(t, cl, ts.URL)
	cl.PostForm(ts.URL+"/chat/account", url.Values{"csrf": {csrf}, "jid": {"me@x"}, "password": {"p"}})
	accID := acctRe.FindStringSubmatch(body(t, mustGet(t, cl, ts.URL+"/settings")))[1]
	cl.PostForm(ts.URL+"/chat/connect", url.Values{"csrf": {csrf}, "account": {accID}})

	// /chat без выбора: список есть, основная панель — плейсхолдер, треда/compose нет.
	list := body(t, mustGet(t, cl, ts.URL+"/chat"))
	if !strings.Contains(list, `class="chat-list"`) || !strings.Contains(list, "Carol") {
		t.Fatalf("список не отрисован на /chat: %s", list)
	}
	if strings.Contains(list, "has-thread") || strings.Contains(list, `action="/chat/send"`) {
		t.Fatalf("на /chat без выбора не должно быть открытого треда: %s", list)
	}
	if !strings.Contains(list, "Выберите диалог") {
		t.Fatalf("нет плейсхолдера пустой основной панели: %s", list)
	}

	// /chat?c=…: тот же экран показывает и список, и открытый тред одновременно.
	both := body(t, mustGet(t, cl, ts.URL+"/chat?c="+openConv(t, cl, ts.URL, csrf, accID, "carol@x")))
	if !strings.Contains(both, `class="chat-list"`) || !strings.Contains(both, "Carol") {
		t.Fatalf("список пропал при открытом треде: %s", both)
	}
	if !strings.Contains(both, "has-thread") || !strings.Contains(both, `action="/chat/send"`) {
		t.Fatalf("тред не открыт на едином экране: %s", both)
	}
	// В списке ведут на токенизированный /chat?c=… (no-JS навигация, JID не в URL), а не на
	// старые полностраничные URL и не на URL с JID.
	if !strings.Contains(both, `href="/chat?c=`) {
		t.Fatalf("нет no-JS ссылок на /chat?c=…: %s", both)
	}
	if strings.Contains(both, `href="/chat?account=`) || strings.Contains(both, "&amp;peer=") || strings.Contains(both, "&amp;room=") {
		t.Fatalf("JID/учётка просочились в навигационный URL: %s", both)
	}
	if strings.Contains(both, `href="/chat/thread`) || strings.Contains(both, `href="/chat/room`) {
		t.Fatalf("остались ссылки на старые полностраничные URL: %s", both)
	}
	// «← Список» присутствует для узкого экрана.
	if !strings.Contains(both, "← Список") {
		t.Fatalf("нет возврата в список для узкого экрана: %s", both)
	}
}

// TestChatURLsHideJID — ключевой инвариант приватности: bare JID собеседника не появляется НИ
// в одном URL страницы чата (href/action). JID остаётся только в теле (отображение, скрытые
// POST-поля, data-* для live-обновлений) — навигация идёт по непрозрачному токену /chat?c=.
func TestChatURLsHideJID(t *testing.T) {
	fake := &fakeRoster{
		contacts: []chat.Contact{{JID: "carol@secret.example", Name: "Carol", Subscription: "both", Online: true}},
	}
	c := contour.New(t.TempDir())
	c.Params = testKDF
	clk := &clock{t: time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)}
	s := NewServer(Config{
		Contour: c, IdleTimeout: 15 * time.Minute, Now: clk.now,
		ChatTransport: func(chat.Account) (chat.Transport, error) { return fake, nil },
	})
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	cl, csrf, accID := loginAddConnect(t, ts, "me@secret.example")

	peer := "carol@secret.example"
	page := body(t, mustGet(t, cl, ts.URL+"/chat?c="+openConv(t, cl, ts.URL, csrf, accID, peer)))

	// JID присутствует в теле страницы (это не утечка — контакт виден на экране)…
	if !strings.Contains(page, peer) {
		t.Fatalf("ожидалось, что JID показан в теле страницы: %s", page)
	}
	// …но ни в одном URL (href/action) его быть не должно: навигация только по токену.
	urlRe := regexp.MustCompile(`(?:href|action)="([^"]*)"`)
	for _, m := range urlRe.FindAllStringSubmatch(page, -1) {
		if strings.ContainsAny(m[1], "@") || strings.Contains(m[1], "peer=") || strings.Contains(m[1], "room=") || strings.Contains(m[1], "account=") {
			t.Fatalf("приватные данные просочились в URL %q на странице чата", m[1])
		}
	}
}

// TestChatSearchUI — поиск по истории чата на едином экране: /chat?q= находит сообщения,
// подсвечивает совпадение и ведёт на нужный тред; пустое/безрезультатное состояние корректно.
func TestChatSearchUI(t *testing.T) {
	ts := httptest.NewServer(func() http.Handler { s, _, _ := newTestServer(t); return s.Handler() }())
	defer ts.Close()
	cl, csrf, accID := loginAddConnect(t, ts, "me@jabber.example")

	peer := "bob@jabber.example"
	// исходящее сохраняется синхронно (eng.Send аппендит до возврата) — ждать эхо не нужно.
	resp, err := cl.PostForm(ts.URL+"/chat/send", url.Values{
		"csrf": {csrf}, "account": {accID}, "peer": {peer}, "body": {"договорились на завтра"},
	})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	// поиск по слову из тела (POST — запрос не в URL): одно совпадение с подсветкой и ссылкой
	// на тред собеседника по непрозрачному токену.
	found := body(t, mustPostForm(t, cl, ts.URL+"/chat/search", url.Values{"csrf": {csrf}, "q": {"завтра"}}))
	if !strings.Contains(found, "Поиск: «завтра»") {
		t.Fatalf("нет заголовка поиска: %s", found)
	}
	if !strings.Contains(found, "<mark>завтра</mark>") {
		t.Fatalf("совпадение не подсвечено <mark>: %s", found)
	}
	if !strings.Contains(found, `href="/chat?c=`) {
		t.Fatalf("нет токенизированной ссылки на тред собеседника: %s", found)
	}
	if strings.Contains(found, "peer="+url.QueryEscape(peer)) || strings.Contains(found, "peer="+peer) {
		t.Fatalf("JID собеседника просочился в ссылку результата: %s", found)
	}

	// нет совпадений → внятное пустое состояние.
	none := body(t, mustPostForm(t, cl, ts.URL+"/chat/search", url.Values{"csrf": {csrf}, "q": {"нетакогослова"}}))
	if !strings.Contains(none, "Ничего не найдено") {
		t.Fatalf("ожидалось «Ничего не найдено»: %s", none)
	}

	// пустой запрос → обычный экран (плейсхолдер основной панели, без панели поиска).
	plain := body(t, mustGet(t, cl, ts.URL+"/chat"))
	if strings.Contains(plain, "Поиск: «") {
		t.Fatalf("на /chat без q не должно быть панели поиска: %s", plain)
	}
	if !strings.Contains(plain, "Выберите диалог") {
		t.Fatalf("нет плейсхолдера основной панели: %s", plain)
	}
}

// TestChatLegacyRedirects — старые закладки /chat/thread и /chat/room ведут на единый экран.
func TestChatLegacyRedirects(t *testing.T) {
	ts := httptest.NewServer(func() http.Handler { s, _, _ := newTestServer(t); return s.Handler() }())
	defer ts.Close()
	cl := newClient(t)
	doSetup(t, cl, ts.URL, "login", "duress")
	doLogin(t, cl, ts.URL, "login").Body.Close()

	for _, tc := range []struct{ from, wantPrefix string }{
		{"/chat/thread?account=a&peer=bob@x", "/chat?"},
		{"/chat/room?account=a&room=team@conf.x", "/chat?"},
	} {
		resp := mustGet(t, cl, ts.URL+tc.from)
		loc := resp.Header.Get("Location")
		resp.Body.Close()
		if resp.StatusCode != http.StatusSeeOther || !strings.HasPrefix(loc, tc.wantPrefix) {
			t.Fatalf("%s: ожидался редирект на %s…, получили %d %q", tc.from, tc.wantPrefix, resp.StatusCode, loc)
		}
	}
}

// TestChatAccountsInSettings — управление учётками XMPP живёт в Настройках, а не на экране чата.
func TestChatAccountsInSettings(t *testing.T) {
	s, _, _ := newTestServer(t)
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	cl := newClient(t)
	doSetup(t, cl, ts.URL, "login", "duress")
	doLogin(t, cl, ts.URL, "login").Body.Close()
	csrf := grabCSRF(t, cl, ts.URL)

	// Добавление учётки редиректит в Настройки (а не на /chat).
	resp, err := cl.PostForm(ts.URL+"/chat/account", url.Values{
		"csrf": {csrf}, "jid": {"me@jabber.example"}, "password": {"p"}, "port": {"5222"},
	})
	if err != nil {
		t.Fatal(err)
	}
	loc := resp.Header.Get("Location")
	resp.Body.Close()
	if loc != "/settings" {
		t.Fatalf("добавление учётки должно вести в Настройки, получили %q", loc)
	}
	// Форма добавления и сама учётка — в Настройках; на чате их нет.
	settings := body(t, mustGet(t, cl, ts.URL+"/settings"))
	if !strings.Contains(settings, `action="/chat/account"`) || !strings.Contains(settings, "me@jabber.example") {
		t.Fatalf("в Настройках нет управления учётками: %s", settings)
	}
	if chatPage := body(t, mustGet(t, cl, ts.URL+"/chat")); strings.Contains(chatPage, `action="/chat/account"`) {
		t.Fatalf("форма добавления учётки не должна быть на экране чата: %s", chatPage)
	}
}

func TestChatRequiresAuth(t *testing.T) {
	s, _, c := newTestServer(t)
	if err := c.Init([]byte("login"), []byte("duress")); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()

	resp := mustGet(t, newClient(t), ts.URL+"/chat")
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/" {
		t.Fatalf("неавторизованный /chat: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	resp.Body.Close()
}

// --- live-обновления (поллинг + AJAX-отправка) ---

// getEvents дергает пассивный live-эндпоинт и декодирует ответ.
func getEvents(t *testing.T, cl *http.Client, base, convTok, after string) chatEventsResp {
	t.Helper()
	u := base + "/chat/events?" + url.Values{"c": {convTok}, "after": {after}}.Encode()
	req, _ := http.NewRequest(http.MethodGet, u, nil)
	req.Header.Set("X-Requested-With", "fetch")
	resp, err := cl.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/chat/events: статус %d", resp.StatusCode)
	}
	var er chatEventsResp
	if err := json.NewDecoder(resp.Body).Decode(&er); err != nil {
		t.Fatal(err)
	}
	return er
}

// ajaxSend отправляет форму через fetch-режим (X-Requested-With) и декодирует JSON-ответ.
func ajaxSend(t *testing.T, cl *http.Client, base, path string, form url.Values) chatEventsResp {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, base+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Requested-With", "fetch")
	resp, err := cl.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("ajax /chat/send: статус %d body %s", resp.StatusCode, body(t, resp))
	}
	var er chatEventsResp
	if err := json.NewDecoder(resp.Body).Decode(&er); err != nil {
		t.Fatal(err)
	}
	return er
}

// connectLoopback: setup+login, добавляет учётку и подключает loopback-транспорт. Возвращает
// авторизованный клиент, id учётки и csrf.
func connectLoopback(t *testing.T, ts *httptest.Server) (*http.Client, string, string) {
	t.Helper()
	cl := newClient(t)
	doSetup(t, cl, ts.URL, "login", "duress")
	doLogin(t, cl, ts.URL, "login").Body.Close()
	csrf := grabCSRF(t, cl, ts.URL)
	resp, err := cl.PostForm(ts.URL+"/chat/account", url.Values{
		"csrf": {csrf}, "jid": {"me@x"}, "password": {"p"}, "port": {"5222"},
	})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	m := acctRe.FindStringSubmatch(body(t, mustGet(t, cl, ts.URL+"/settings")))
	if m == nil {
		t.Fatal("id учётки не найден в Настройках")
	}
	accID := m[1]
	resp, err = cl.PostForm(ts.URL+"/chat/connect", url.Values{"csrf": {csrf}, "account": {accID}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return cl, accID, csrf
}

// TestChatLiveEventsAndAjaxSend: отправка через fetch возвращает JSON (не редирект) с исходящим;
// loopback-эхо доезжает через поллинг /chat/events; повторный запрос с курсором дедуплицирован.
func TestChatLiveEventsAndAjaxSend(t *testing.T) {
	s, _, _ := newTestServer(t)
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	cl, accID, csrf := connectLoopback(t, ts)

	peer := "bob@x"
	convTok := openConv(t, cl, ts.URL, csrf, accID, peer) // токен диалога для поллинга /chat/events
	er := ajaxSend(t, cl, ts.URL, "/chat/send", url.Values{
		"csrf": {csrf}, "account": {accID}, "peer": {peer}, "body": {"привет"}, "after": {""},
	})
	if !strings.Contains(strings.Join(er.Messages, "\n"), "привет") {
		t.Fatalf("ajax-send не вернул исходящее: %+v", er.Messages)
	}
	if !strings.Contains(strings.Join(er.Messages, "\n"), "data-id=") {
		t.Fatalf("фрагмент без data-id: %+v", er.Messages)
	}

	// Эхо приходит асинхронно — оно могло попасть уже в ответ на отправку либо доехать
	// последующими поллингами. Копим всё увиденное и продвигаем курсор.
	var seen strings.Builder
	seen.WriteString(strings.Join(er.Messages, "\n"))
	last := er.Last
	deadline := time.Now().Add(3 * time.Second)
	for !strings.Contains(seen.String(), "↩ привет") {
		if time.Now().After(deadline) {
			t.Fatalf("loopback-эхо не пришло через /chat/events")
		}
		time.Sleep(15 * time.Millisecond)
		ev := getEvents(t, cl, ts.URL, convTok, last)
		if len(ev.Messages) > 0 {
			seen.WriteString("\n")
			seen.WriteString(strings.Join(ev.Messages, "\n"))
			last = ev.Last
		}
	}
	// после того как всё вычитано курсором, повторный запрос обязан быть пустым (дедуп)
	if again := getEvents(t, cl, ts.URL, convTok, last); len(again.Messages) != 0 {
		t.Fatalf("повторный poll с курсором не пуст: %+v", again.Messages)
	}
}

// TestLivePollDoesNotExtendSession — ключевой инвариант: пассивный поллинг НЕ продлевает idle-lock.
// Иначе открытая вкладка чата держала бы контур разблокированным вечно.
func TestLivePollDoesNotExtendSession(t *testing.T) {
	s, clk, c := newTestServer(t)
	if err := c.Init([]byte("login"), []byte("duress")); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	cl := newClient(t)
	doLogin(t, cl, ts.URL, "login").Body.Close() // lastSeen = t0

	// в пределах idle — поллинг отвечает 200 (и НЕ двигает lastSeen)
	clk.advance(10 * time.Minute)
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/chat/events", nil)
	req.Header.Set("X-Requested-With", "fetch")
	resp, err := cl.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("poll в пределах idle: ожидался 200, получено %d", resp.StatusCode)
	}

	// суммарно 16 мин с последней НАСТОЯЩЕЙ активности (login) > idle 15м. Если бы поллинг
	// продлевал сессию, lastSeen был бы 10-минутной давности и запрос прошёл бы — но он лочится.
	clk.advance(6 * time.Minute)
	req2, _ := http.NewRequest(http.MethodGet, ts.URL+"/chat/events", nil)
	req2.Header.Set("X-Requested-With", "fetch")
	resp2, err := cl.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("после простоя поллинг обязан отдать 401 (сессия заблокирована), получено %d", resp2.StatusCode)
	}
}

// TestCSPRelaxedInsideContour: JS-релакс CSP (script-src/connect-src 'self') действует внутри
// контура (сейф, ссылки, чат — генерация пароля / копирование / live-обновления), а критичный
// путь входа (/, /login, /setup — ввод паролей до открытия контура) остаётся со строгим
// default-src 'none' без скриптов как defense-in-depth.
func TestCSPRelaxedInsideContour(t *testing.T) {
	s, _, c := newTestServer(t)
	if err := c.Init([]byte("login"), []byte("duress")); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	cl := newClient(t)
	doLogin(t, cl, ts.URL, "login").Body.Close()

	for _, path := range []string{"/chat", "/vault", "/links"} {
		csp := mustGet(t, cl, ts.URL+path).Header.Get("Content-Security-Policy")
		if !strings.Contains(csp, "script-src 'self'") || !strings.Contains(csp, "connect-src 'self'") {
			t.Fatalf("%s CSP без релакса для JS: %q", path, csp)
		}
	}
	// Путь входа остаётся строгим и без скриптов (даже /login/, /setup — POST-хендлеры, но
	// GET на них тоже проходит через middleware).
	for _, path := range []string{"/", "/login", "/setup"} {
		csp := mustGet(t, cl, ts.URL+path).Header.Get("Content-Security-Policy")
		if strings.Contains(csp, "script-src") {
			t.Fatalf("%s CSP допускает скрипты: %q", path, csp)
		}
		if !strings.Contains(csp, "default-src 'none'") {
			t.Fatalf("%s CSP не строгий: %q", path, csp)
		}
	}
}

// TestChatNoJSFallbackIntact: без JS чат работает по-прежнему — meta-refresh в <noscript>
// на открытом треде, а обычная (не fetch) отправка формы редиректит на тред (303).
func TestChatNoJSFallbackIntact(t *testing.T) {
	s, _, _ := newTestServer(t)
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	cl, accID, csrf := connectLoopback(t, ts)

	peer := "bob@x"
	page := body(t, mustGet(t, cl, ts.URL+"/chat?c="+openConv(t, cl, ts.URL, csrf, accID, peer)))
	if !strings.Contains(page, "<noscript>") || !strings.Contains(page, `http-equiv="refresh"`) {
		t.Fatalf("нет no-JS meta-refresh в <noscript>: %s", page)
	}
	if !strings.Contains(page, `src="/app.js"`) {
		t.Fatalf("не подключён /app.js: %s", page)
	}

	// обычная отправка (без X-Requested-With) — прежний путь: 303 на тред
	resp, err := cl.PostForm(ts.URL+"/chat/send", url.Values{
		"csrf": {csrf}, "account": {accID}, "peer": {peer}, "body": {"без-js"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("no-JS отправка: ожидался 303, получено %d", resp.StatusCode)
	}
}
