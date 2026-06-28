package chat

import (
	"context"
	"sync"
	"testing"
	"time"
)

// --- Store: комнаты и групповые сообщения ---

func TestRoomCRUDAndPersist(t *testing.T) {
	s, path, dek := tmpStore(t)
	a, _ := s.AddAccount(Account{JID: "me@x"})

	// AddRoom идемпотентен по (account, jid); повторный вызов обновляет ник.
	if _, err := s.AddRoom(a.ID, "team@conf.x", "neo"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddRoom(a.ID, "team@conf.x", "trinity"); err != nil {
		t.Fatal(err)
	}
	if rs := s.Rooms(a.ID); len(rs) != 1 || rs[0].Nick != "trinity" {
		t.Fatalf("AddRoom не идемпотентен/не обновил ник: %+v", rs)
	}
	if rm, ok := s.FindRoom(a.ID, "TEAM@conf.x"); !ok || rm.Nick != "trinity" {
		t.Fatalf("FindRoom (регистронезависимо): %+v ok=%v", rm, ok)
	}

	// Групповые сообщения: входящее (чужое) и отражённое (наше).
	base := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	s.AppendRoomMessage(a.ID, "team@conf.x", "trinity", "наше", true, base.Add(time.Minute))
	s.AppendRoomMessage(a.ID, "team@conf.x", "morpheus", "привет", false, base)

	th := s.RoomThread(a.ID, "team@conf.x")
	if len(th) != 2 || !th[0].Room || th[0].Nick != "morpheus" || th[1].Nick != "trinity" {
		t.Fatalf("RoomThread порядок/поля: %+v", th)
	}
	if !th[1].Out {
		t.Fatalf("отражённое сообщение должно быть Out: %+v", th[1])
	}

	// 1:1 Thread/Conversations не должны видеть групповые сообщения.
	if len(s.Thread(a.ID, "team@conf.x")) != 0 {
		t.Fatal("1:1 Thread не должен включать групповые сообщения")
	}
	if len(s.Conversations(a.ID)) != 0 {
		t.Fatal("1:1 Conversations не должен включать комнаты")
	}

	// RoomConversations: одна комната, непрочитано = 1 (входящее morpheus), последнее — наше.
	rc := s.RoomConversations(a.ID)
	if len(rc) != 1 || rc[0].Unread != 1 || rc[0].LastBody != "наше" || rc[0].LastNick != "trinity" {
		t.Fatalf("RoomConversations: %+v", rc)
	}

	// MarkRead обнуляет непрочитанные комнаты.
	if err := s.MarkRead(a.ID, "team@conf.x", base.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if rc := s.RoomConversations(a.ID); rc[0].Unread != 0 {
		t.Fatalf("после MarkRead непрочитанных = %d", rc[0].Unread)
	}

	// Персист round-trip.
	s2, err := Open(path, dek)
	if err != nil {
		t.Fatal(err)
	}
	if len(s2.Rooms(a.ID)) != 1 || len(s2.RoomThread(a.ID, "team@conf.x")) != 2 {
		t.Fatalf("после Open: rooms=%d msgs=%d", len(s2.Rooms(a.ID)), len(s2.RoomThread(a.ID, "team@conf.x")))
	}

	// RemoveRoom убирает комнату из списка (и из RoomConversations), но историю оставляет в store.
	if err := s.RemoveRoom(a.ID, "team@conf.x"); err != nil {
		t.Fatal(err)
	}
	if len(s.Rooms(a.ID)) != 0 {
		t.Fatal("комната не удалена из persisted-списка")
	}
	if rc := s.RoomConversations(a.ID); len(rc) != 0 {
		t.Fatalf("вышедшая комната не должна быть в списке: %+v", rc)
	}
	if len(s.RoomThread(a.ID, "team@conf.x")) != 2 {
		t.Fatal("история вышедшей комнаты должна остаться доступной через RoomThread")
	}
}

func TestDeleteAccountRemovesRooms(t *testing.T) {
	s, _, _ := tmpStore(t)
	a, _ := s.AddAccount(Account{JID: "me@x"})
	s.AddRoom(a.ID, "r@conf.x", "n")
	s.AppendRoomMessage(a.ID, "r@conf.x", "x", "hi", false, time.Now())
	if err := s.DeleteAccount(a.ID); err != nil {
		t.Fatal(err)
	}
	if len(s.Rooms(a.ID)) != 0 || len(s.RoomThread(a.ID, "r@conf.x")) != 0 {
		t.Fatal("DeleteAccount должен удалить комнаты и их сообщения")
	}
}

// --- Engine: проксирование к chat.GroupChat ---

// fakeGroup — транспорт с chat.GroupChat для проверки движка без сети.
type fakeGroup struct {
	mu        sync.Mutex
	ch        chan IncomingMessage
	joined    map[string]string // roomJID → nick
	joinOrder []string
	left      []string
	sent      []string // "room|body"
	subjects  map[string]string
	occ       map[string][]Occupant
	subj      map[string]string
	joinErr   error
}

func newFakeGroup() *fakeGroup {
	return &fakeGroup{
		joined: map[string]string{}, subjects: map[string]string{},
		occ: map[string][]Occupant{}, subj: map[string]string{},
	}
}

func (f *fakeGroup) Connect(context.Context) (<-chan IncomingMessage, error) {
	f.ch = make(chan IncomingMessage, 8)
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
	if f.joinErr != nil {
		return f.joinErr
	}
	f.joined[room] = nick
	f.joinOrder = append(f.joinOrder, room)
	return nil
}
func (f *fakeGroup) LeaveRoom(_ context.Context, room string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.left = append(f.left, room)
	delete(f.joined, room)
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
	f.subjects[room] = subject
	return nil
}
func (f *fakeGroup) Occupants(room string) []Occupant {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.occ[room]
}
func (f *fakeGroup) Subject(room string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.subj[room]
}

func waitFor(t *testing.T, cond func() bool, msg string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal(msg)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestEngineGroupChat(t *testing.T) {
	st, _, _ := tmpStore(t)
	a, _ := st.AddAccount(Account{JID: "me@x"})
	fake := newFakeGroup()
	e := NewEngine(st, func(Account) (Transport, error) { return fake, nil })

	// До подключения: SendRoom падает «не подключено», JoinRoom персистит оптимистично.
	if err := e.SendRoom(a.ID, "r@conf.x", "x"); err != errNotConnected {
		t.Fatalf("SendRoom без Connect: %v", err)
	}
	if err := e.JoinRoom(a.ID, "early@conf.x", "neo"); err != nil {
		t.Fatalf("JoinRoom без Connect должен персистить: %v", err)
	}
	if len(st.Rooms(a.ID)) != 1 {
		t.Fatal("JoinRoom без Connect должен сохранить комнату")
	}

	if err := e.Connect(a.ID); err != nil {
		t.Fatal(err)
	}
	defer e.Disconnect()

	// Авто-перезаход: persisted-комната early@ должна быть заджойнена при Connect.
	waitFor(t, func() bool {
		fake.mu.Lock()
		defer fake.mu.Unlock()
		return fake.joined["early@conf.x"] == "neo"
	}, "авто-перезаход в early@conf.x не произошёл")

	// JoinRoom при подключении: живой заход + персист.
	if err := e.JoinRoom(a.ID, "team@conf.x", "trinity"); err != nil {
		t.Fatalf("JoinRoom: %v", err)
	}
	fake.mu.Lock()
	if fake.joined["team@conf.x"] != "trinity" {
		t.Fatalf("живой заход не вызван: %+v", fake.joined)
	}
	fake.mu.Unlock()
	if _, ok := st.FindRoom(a.ID, "team@conf.x"); !ok {
		t.Fatal("комната не персистнута")
	}

	// Ник по умолчанию из localpart JID, если не задан.
	if err := e.JoinRoom(a.ID, "def@conf.x", ""); err != nil {
		t.Fatal(err)
	}
	fake.mu.Lock()
	if fake.joined["def@conf.x"] != "me" {
		t.Fatalf("ник по умолчанию ожидался 'me': %q", fake.joined["def@conf.x"])
	}
	fake.mu.Unlock()

	// SendRoom: делегирует и НЕ пишет локально (история придёт отражением).
	if err := e.SendRoom(a.ID, "team@conf.x", "привет всем"); err != nil {
		t.Fatal(err)
	}
	fake.mu.Lock()
	gotSent := len(fake.sent) == 1 && fake.sent[0] == "team@conf.x|привет всем"
	fake.mu.Unlock()
	if !gotSent {
		t.Fatal("SendRoom не делегирован")
	}
	if len(st.RoomThread(a.ID, "team@conf.x")) != 0 {
		t.Fatal("SendRoom не должен писать в историю локально")
	}

	// Входящие групповые сообщения через канал: чужое и отражённое наше.
	fake.ch <- IncomingMessage{Peer: "team@conf.x", Body: "от morpheus", Nick: "morpheus", Room: true}
	fake.ch <- IncomingMessage{Peer: "team@conf.x", Body: "привет всем", Nick: "trinity", Room: true, Out: true}
	waitFor(t, func() bool { return len(st.RoomThread(a.ID, "team@conf.x")) == 2 }, "групповые сообщения не сохранены")
	th := st.RoomThread(a.ID, "team@conf.x")
	if th[0].Nick != "morpheus" || th[0].Out || !th[1].Out {
		t.Fatalf("маршрутизация/направление групповых: %+v", th)
	}

	// SetRoomSubject делегируется.
	if err := e.SetRoomSubject(a.ID, "team@conf.x", "тема дня"); err != nil {
		t.Fatal(err)
	}
	fake.mu.Lock()
	subjOK := fake.subjects["team@conf.x"] == "тема дня"
	fake.subj["team@conf.x"] = "тема дня"
	fake.occ["team@conf.x"] = []Occupant{{Nick: "trinity", Self: true}, {Nick: "morpheus"}}
	fake.mu.Unlock()
	if !subjOK {
		t.Fatal("SetSubject не делегирован")
	}
	if e.RoomSubject(a.ID, "team@conf.x") != "тема дня" {
		t.Fatal("RoomSubject не проксирован")
	}
	if len(e.RoomOccupants(a.ID, "team@conf.x")) != 2 {
		t.Fatal("RoomOccupants не проксирован")
	}

	// LeaveRoom: живой выход + удаление из persisted.
	if err := e.LeaveRoom(a.ID, "team@conf.x"); err != nil {
		t.Fatal(err)
	}
	fake.mu.Lock()
	leftOK := len(fake.left) == 1 && fake.left[0] == "team@conf.x"
	fake.mu.Unlock()
	if !leftOK {
		t.Fatal("LeaveRoom не делегирован")
	}
	if _, ok := st.FindRoom(a.ID, "team@conf.x"); ok {
		t.Fatal("комната не удалена из persisted после LeaveRoom")
	}
}

func TestEngineGroupChatUnsupported(t *testing.T) {
	st, _, _ := tmpStore(t)
	a, _ := st.AddAccount(Account{JID: "me@x"})
	e := NewEngine(st, NewLoopbackTransport) // loopback не реализует GroupChat
	if err := e.Connect(a.ID); err != nil {
		t.Fatal(err)
	}
	defer e.Disconnect()
	if err := e.SendRoom(a.ID, "r@conf.x", "x"); err != ErrGroupChatUnsupported {
		t.Fatalf("ожидалось ErrGroupChatUnsupported, получено %v", err)
	}
}

func TestEngineJoinRoomLiveError(t *testing.T) {
	st, _, _ := tmpStore(t)
	a, _ := st.AddAccount(Account{JID: "me@x"})
	fake := newFakeGroup()
	fake.joinErr = context.DeadlineExceeded
	e := NewEngine(st, func(Account) (Transport, error) { return fake, nil })
	if err := e.Connect(a.ID); err != nil {
		t.Fatal(err)
	}
	defer e.Disconnect()
	// Живой заход падает → комната НЕ должна персиститься.
	if err := e.JoinRoom(a.ID, "bad@conf.x", "neo"); err == nil {
		t.Fatal("ожидалась ошибка живого захода")
	}
	if _, ok := st.FindRoom(a.ID, "bad@conf.x"); ok {
		t.Fatal("при ошибке живого захода комната не должна персиститься")
	}
}
