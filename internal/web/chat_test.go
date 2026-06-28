package web

import (
	"context"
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

	chatPage := body(t, mustGet(t, cl, ts.URL+"/chat"))
	if !strings.Contains(chatPage, "me@jabber.example") {
		t.Fatalf("учётка не показана: %s", chatPage)
	}
	m := acctRe.FindStringSubmatch(chatPage)
	if m == nil {
		t.Fatal("id учётки не найден на /chat")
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
	resp.Body.Close()

	// в треде должны появиться исходящее и loopback-эхо (входящее)
	threadURLStr := ts.URL + "/chat/thread?" + url.Values{"account": {accID}, "peer": {peer}}.Encode()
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
	accID := acctRe.FindStringSubmatch(body(t, mustGet(t, cl, ts.URL+"/chat")))[1]
	cl.PostForm(ts.URL+"/chat/connect", url.Values{"csrf": {csrf}, "account": {accID}})

	peer := "bob@x"
	threadURLStr := ts.URL + "/chat/thread?" + url.Values{"account": {accID}, "peer": {peer}}.Encode()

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
	accID := acctRe.FindStringSubmatch(body(t, mustGet(t, cl, ts.URL+"/chat")))[1]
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
	accID := acctRe.FindStringSubmatch(body(t, mustGet(t, cl, ts.URL+"/chat")))[1]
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

	threadURLStr := ts.URL + "/chat/thread?" + url.Values{"account": {accID}, "peer": {selfJID}}.Encode()
	tb := body(t, mustGet(t, cl, threadURLStr))
	if !strings.Contains(tb, "Напоминание о ротации") || !strings.Contains(tb, "GitHub-rot") {
		t.Fatalf("в треде «с собой» нет напоминания: %s", tb)
	}
	if !strings.Contains(tb, "Просрочено") {
		t.Fatalf("ожидалась пометка «Просрочено»: %s", tb)
	}
	if n := strings.Count(tb, "Напоминание о ротации"); n != 1 {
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
	resp.Body.Close()
	fake.mu.Lock()
	if fake.joined[room] != "me" {
		t.Fatalf("JoinRoom не делегирован: %+v", fake.joined)
	}
	fake.mu.Unlock()

	// /chat показывает комнату в секции «Комнаты».
	page := body(t, mustGet(t, cl, ts.URL+"/chat"))
	if !strings.Contains(page, "Комнаты (групповые чаты)") || !strings.Contains(page, room) {
		t.Fatalf("комната не показана на /chat: %s", page)
	}

	// Страница комнаты: участники, индикатор «без E2E».
	roomURLStr := ts.URL + "/chat/room?" + url.Values{"account": {accID}, "room": {room}}.Encode()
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
