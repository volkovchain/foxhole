package chat

import (
	"context"
	"crypto/rand"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"foxhole/internal/crypto"
)

func newDEK(t *testing.T) []byte {
	t.Helper()
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	return k
}

func tmpStore(t *testing.T) (*Store, string, []byte) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "chat.dat")
	dek := newDEK(t)
	s, err := Create(path, dek)
	if err != nil {
		t.Fatal(err)
	}
	return s, path, dek
}

func TestAccountCRUD(t *testing.T) {
	s, _, _ := tmpStore(t)
	a, err := s.AddAccount(Account{JID: "neo@jabber.example", Password: "p", UseTor: true})
	if err != nil {
		t.Fatal(err)
	}
	if a.ID == "" || a.Port != 5222 {
		t.Fatalf("учётка: id=%q port=%d", a.ID, a.Port)
	}
	if got, ok := s.FindAccount("neo@jabber.example"); !ok || got.ID != a.ID {
		t.Fatal("FindAccount по JID")
	}
	if len(s.ListAccounts()) != 1 {
		t.Fatal("ListAccounts")
	}
	if err := s.DeleteAccount(a.ID); err != nil {
		t.Fatal(err)
	}
	if len(s.ListAccounts()) != 0 {
		t.Fatal("учётка не удалена")
	}
}

func TestMessagesAfter(t *testing.T) {
	s, _, _ := tmpStore(t)
	base := time.Date(2026, 1, 1, 10, 0, 0, 0, time.UTC)
	m1, _ := s.AppendOutgoing("a", "bob@x", "один", base)
	m2, _ := s.AppendIncoming("a", "bob@x", "два", base.Add(time.Second))
	m3, _ := s.AppendOutgoing("a", "bob@x", "три", base.Add(2*time.Second))
	// шум: другой собеседник и групповое — не должны попадать
	_, _ = s.AppendIncoming("a", "carol@x", "чужое", base.Add(3*time.Second))
	_, _ = s.AppendRoomMessage("a", "bob@x", "n", "групповое", false, base.Add(4*time.Second))

	// пустой курсор — весь хвост 1:1 по порядку
	all := s.MessagesAfter("a", "bob@x", false, "", 0)
	if len(all) != 3 || all[0].ID != m1.ID || all[2].ID != m3.ID {
		t.Fatalf("весь хвост: %+v", all)
	}
	// после m1 — только m2, m3
	after := s.MessagesAfter("a", "bob@x", false, m1.ID, 0)
	if len(after) != 2 || after[0].ID != m2.ID || after[1].ID != m3.ID {
		t.Fatalf("после m1: %+v", after)
	}
	// после последнего — пусто
	if got := s.MessagesAfter("a", "bob@x", false, m3.ID, 0); len(got) != 0 {
		t.Fatalf("после последнего ожидалось пусто: %+v", got)
	}
	// неизвестный курсор — весь хвост (клиент дедуплицирует)
	if got := s.MessagesAfter("a", "bob@x", false, "deadbeef", 0); len(got) != 3 {
		t.Fatalf("неизвестный курсор → весь хвост, получено %d", len(got))
	}
	// limit подрезает до последних N
	if got := s.MessagesAfter("a", "bob@x", false, "", 2); len(got) != 2 || got[0].ID != m2.ID {
		t.Fatalf("limit=2: %+v", got)
	}
	// room=true изолирован от 1:1
	if got := s.MessagesAfter("a", "bob@x", true, "", 0); len(got) != 1 || !got[0].Room {
		t.Fatalf("групповой тред: %+v", got)
	}
}

func TestSearch(t *testing.T) {
	s, _, _ := tmpStore(t)
	base := time.Date(2026, 1, 1, 10, 0, 0, 0, time.UTC)
	s.AppendOutgoing("a", "bob@x", "Привет, как дела", base)
	s.AppendIncoming("a", "bob@x", "Дела отличные", base.Add(time.Second))
	s.AppendRoomMessage("a", "room@conf.x", "carol", "обсуждаем ДЕЛА", true, base.Add(2*time.Second))
	// шум: другая учётка не должна попадать в результаты
	s.AppendOutgoing("b", "eve@x", "чужие дела", base.Add(3*time.Second))

	got := s.Search("a", "дела")
	if len(got) != 3 {
		t.Fatalf("ожидалось 3 совпадения (1:1 + room, обе учётки «a»), получено %d: %+v", len(got), got)
	}
	// сортировка по убыванию времени — свежее сверху
	if !got[0].Time.After(got[1].Time) || !got[1].Time.After(got[2].Time) {
		t.Fatalf("результаты не отсортированы по убыванию времени: %+v", got)
	}
	// оба типа присутствуют
	var has1x1, hasRoom bool
	for _, m := range got {
		if m.Account != "a" {
			t.Fatalf("в результат попала чужая учётка: %+v", m)
		}
		if m.Room {
			hasRoom = true
		} else {
			has1x1 = true
		}
	}
	if !has1x1 || !hasRoom {
		t.Fatalf("ожидались и 1:1, и групповые сообщения: %+v", got)
	}

	// совпадение по нику собеседника в комнате
	if got := s.Search("a", "carol"); len(got) != 1 || !got[0].Room {
		t.Fatalf("поиск по нику: %+v", got)
	}
	// совпадение по JID собеседника
	if got := s.Search("a", "bob@x"); len(got) != 2 {
		t.Fatalf("поиск по JID собеседника должен дать 2 сообщения диалога: %+v", got)
	}
	// пустой запрос → nil
	if got := s.Search("a", "   "); got != nil {
		t.Fatalf("пустой запрос должен вернуть nil, получено %+v", got)
	}
	// нет совпадений
	if got := s.Search("a", "нетакого"); len(got) != 0 {
		t.Fatalf("ожидалось пусто, получено %+v", got)
	}
}

func TestMessagePersistRoundTrip(t *testing.T) {
	s, path, dek := tmpStore(t)
	a, _ := s.AddAccount(Account{JID: "me@x", Password: "p"})
	if _, err := s.AppendOutgoing(a.ID, "bob@x", "привет", time.Time{}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AppendIncoming(a.ID, "bob@x", "ответ", time.Time{}); err != nil {
		t.Fatal(err)
	}

	s2, err := Open(path, dek)
	if err != nil {
		t.Fatal(err)
	}
	if th := s2.Thread(a.ID, "bob@x"); len(th) != 2 {
		t.Fatalf("после Open сообщений = %d", len(th))
	}
}

func TestFailedSaveDoesNotMutateInMemoryOrDisk(t *testing.T) {
	s, path, dek := tmpStore(t)
	a, err := s.AddAccount(Account{JID: "stable@example.com"})
	if err != nil {
		t.Fatal(err)
	}

	s.path = filepath.Join(t.TempDir(), "missing", "chat.dat")
	if _, err := s.AppendIncoming(a.ID, "peer@example.com", "lost", time.Now()); err == nil {
		t.Fatal("AppendIncoming при недоступном пути должен вернуть ошибку")
	}
	if got := s.Thread(a.ID, "peer@example.com"); len(got) != 0 {
		t.Fatalf("память изменилась после failed save: %+v", got)
	}
	if err := s.DeleteAccount(a.ID); err == nil {
		t.Fatal("DeleteAccount при недоступном пути должен вернуть ошибку")
	}
	if _, ok := s.FindAccount(a.ID); !ok {
		t.Fatal("учётка исчезла из памяти после failed save")
	}

	persisted, err := Open(path, dek)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := persisted.FindAccount(a.ID); !ok {
		t.Fatal("учётка исчезла с диска после failed save")
	}
}

func TestWrongDEK(t *testing.T) {
	s, path, _ := tmpStore(t)
	s.AddAccount(Account{JID: "me@x"})
	if _, err := Open(path, newDEK(t)); err != crypto.ErrDecrypt {
		t.Fatalf("Open с чужим DEK: err = %v", err)
	}
}

func TestConversationsUnreadAndMarkRead(t *testing.T) {
	s, _, _ := tmpStore(t)
	a, _ := s.AddAccount(Account{JID: "me@x"})
	base := time.Date(2026, 1, 1, 10, 0, 0, 0, time.UTC)
	s.AppendIncoming(a.ID, "bob@x", "1", base)
	s.AppendIncoming(a.ID, "bob@x", "2", base.Add(time.Minute))
	s.AppendOutgoing(a.ID, "carol@x", "hi", base.Add(2*time.Minute))

	conv := s.Conversations(a.ID)
	if len(conv) != 2 {
		t.Fatalf("диалогов = %d", len(conv))
	}
	// carol последняя по времени → первая в списке
	if conv[0].Peer != "carol@x" {
		t.Fatalf("порядок диалогов: %s", conv[0].Peer)
	}
	bob := convByPeer(conv, "bob@x")
	if bob == nil || bob.Unread != 2 {
		t.Fatalf("непрочитанных у bob: %v", bob)
	}

	if err := s.MarkRead(a.ID, "bob@x", base.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	bob = convByPeer(s.Conversations(a.ID), "bob@x")
	if bob.Unread != 0 {
		t.Fatalf("после MarkRead непрочитанных = %d", bob.Unread)
	}
}

func TestEngineSendReceiveLoopback(t *testing.T) {
	s, _, _ := tmpStore(t)
	a, _ := s.AddAccount(Account{JID: "me@x", Password: "p"})
	e := NewEngine(s, NewLoopbackTransport)

	if err := e.Send(a.ID, "bob@x", "до подключения"); err == nil {
		t.Fatal("Send без Connect должен падать")
	}
	if err := e.Connect(a.ID); err != nil {
		t.Fatal(err)
	}
	if _, st, _ := e.Status(); st != Connected {
		t.Fatalf("состояние = %v", st)
	}
	if err := e.Send(a.ID, "bob@x", "привет"); err != nil {
		t.Fatal(err)
	}

	// эхо приходит асинхронно — ждём появления входящего
	deadline := time.Now().Add(2 * time.Second)
	for {
		th := s.Thread(a.ID, "bob@x")
		if len(th) >= 2 {
			if !th[0].Out || th[1].Out {
				t.Fatalf("порядок/направление: %+v", th)
			}
			if th[1].Body != "↩ привет" {
				t.Fatalf("эхо: %q", th[1].Body)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("эхо не получено, сообщений = %d", len(th))
		}
		time.Sleep(10 * time.Millisecond)
	}
	e.Disconnect()
	if _, st, _ := e.Status(); st != Disconnected {
		t.Fatalf("после Disconnect состояние = %v", st)
	}
}

// selfNotifyTransport — транспорт, реализующий chat.SelfNotifier, для проверки пути NotifySelf.
type selfNotifyTransport struct {
	mu     sync.Mutex
	ch     chan IncomingMessage
	bodies []string
}

func (s *selfNotifyTransport) Connect(context.Context) (<-chan IncomingMessage, error) {
	s.ch = make(chan IncomingMessage, 4)
	return s.ch, nil
}
func (s *selfNotifyTransport) Send(context.Context, string, string) error { return nil }
func (s *selfNotifyTransport) Close() error {
	if s.ch != nil {
		close(s.ch)
	}
	return nil
}
func (s *selfNotifyTransport) NotifySelf(_ context.Context, body string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.bodies = append(s.bodies, body)
	return nil
}

func TestEngineNotifySelf(t *testing.T) {
	st, _, _ := tmpStore(t)
	a, _ := st.AddAccount(Account{JID: "me@x", Password: "p"})
	fake := &selfNotifyTransport{}
	e := NewEngine(st, func(Account) (Transport, error) { return fake, nil })

	// До подключения — ошибка «не подключено».
	if err := e.NotifySelf(a.ID, "x"); err == nil {
		t.Fatal("NotifySelf без Connect должен падать")
	}
	if err := e.Connect(a.ID); err != nil {
		t.Fatal(err)
	}
	defer e.Disconnect()
	if err := e.NotifySelf(a.ID, "пора ротировать"); err != nil {
		t.Fatalf("NotifySelf: %v", err)
	}
	fake.mu.Lock()
	got := append([]string(nil), fake.bodies...)
	fake.mu.Unlock()
	if len(got) != 1 || got[0] != "пора ротировать" {
		t.Fatalf("транспорт получил %v, ожидалось [пора ротировать]", got)
	}
}

func TestEngineNotifySelfUnsupported(t *testing.T) {
	st, _, _ := tmpStore(t)
	a, _ := st.AddAccount(Account{JID: "me@x"})
	e := NewEngine(st, NewLoopbackTransport) // loopback не реализует SelfNotifier
	if err := e.Connect(a.ID); err != nil {
		t.Fatal(err)
	}
	defer e.Disconnect()
	if err := e.NotifySelf(a.ID, "x"); err != ErrSelfNotifyUnsupported {
		t.Fatalf("ожидалось ErrSelfNotifyUnsupported, получено %v", err)
	}
}

type blockingConnectTransport struct {
	started chan struct{}
	closed  chan struct{}
	once    sync.Once
}

func (b *blockingConnectTransport) Connect(ctx context.Context) (<-chan IncomingMessage, error) {
	close(b.started)
	<-ctx.Done()
	return nil, ctx.Err()
}

func (*blockingConnectTransport) Send(context.Context, string, string) error {
	return nil
}

func (b *blockingConnectTransport) Close() error {
	b.once.Do(func() { close(b.closed) })
	return nil
}

func TestDisconnectCancelsInFlightConnect(t *testing.T) {
	st, _, _ := tmpStore(t)
	a, err := st.AddAccount(Account{JID: "me@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	tr := &blockingConnectTransport{started: make(chan struct{}), closed: make(chan struct{})}
	e := NewEngine(st, func(Account) (Transport, error) { return tr, nil })

	connectDone := make(chan error, 1)
	go func() { connectDone <- e.Connect(a.ID) }()
	select {
	case <-tr.started:
	case <-time.After(time.Second):
		t.Fatal("Transport.Connect не начался")
	}
	disconnectDone := make(chan struct{})
	go func() {
		e.Disconnect()
		close(disconnectDone)
	}()

	select {
	case err := <-connectDone:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Connect error = %v, ожидался context.Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Connect не был отменён")
	}
	select {
	case <-disconnectDone:
	case <-time.After(time.Second):
		t.Fatal("Disconnect не завершил barrier")
	}
	if accID, state, _ := e.Status(); accID != "" || state != Disconnected {
		t.Fatalf("Status = (%q, %v), ожидалось disconnected", accID, state)
	}
	select {
	case <-tr.closed:
	default:
		t.Fatal("отменённый транспорт не закрыт")
	}
}

func convByPeer(cs []Conversation, peer string) *Conversation {
	for i := range cs {
		if cs[i].Peer == peer {
			return &cs[i]
		}
	}
	return nil
}
