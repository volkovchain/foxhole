package otr

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"foxhole/internal/chat"
)

// --- in-memory парный транспорт: A.Send доставляется в inbound B и наоборот ---

type recorder struct {
	mu   sync.Mutex
	wire []string
}

func (r *recorder) add(s string) { r.mu.Lock(); r.wire = append(r.wire, s); r.mu.Unlock() }
func (r *recorder) all() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.wire...)
}

type pipe struct {
	self   string
	out    chan chat.IncomingMessage // мой inbound
	peerIn chan chat.IncomingMessage // куда доставляю (inbound собеседника)
	rec    *recorder
	once   sync.Once
}

func (p *pipe) Connect(context.Context) (<-chan chat.IncomingMessage, error) { return p.out, nil }

func (p *pipe) Send(_ context.Context, _ string, body string) (err error) {
	// Доставка в закрытый канал собеседника возможна при teardown — гасим паникой recover.
	defer func() {
		if recover() != nil {
			err = errors.New("pipe: peer closed")
		}
	}()
	p.rec.add(body)
	p.peerIn <- chat.IncomingMessage{Peer: p.self, Body: body, Time: time.Now()}
	return nil
}

func (p *pipe) Close() error {
	p.once.Do(func() { close(p.out) })
	return nil
}

func pipePair(aJID, bJID string) (*pipe, *pipe) {
	chA := make(chan chat.IncomingMessage, 64)
	chB := make(chan chat.IncomingMessage, 64)
	a := &pipe{self: aJID, out: chA, peerIn: chB, rec: &recorder{}}
	b := &pipe{self: bJID, out: chB, peerIn: chA, rec: &recorder{}}
	return a, b
}

func constFactory(tr chat.Transport) chat.TransportFactory {
	return func(chat.Account) (chat.Transport, error) { return tr, nil }
}

type memKeyStore struct {
	mu sync.Mutex
	m  map[string][]byte
}

func newMemKeyStore() *memKeyStore { return &memKeyStore{m: map[string][]byte{}} }

func (k *memKeyStore) OTRKey(id string) ([]byte, bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	v, ok := k.m[id]
	return v, ok && len(v) > 0
}

func (k *memKeyStore) SetOTRKey(id string, raw []byte) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.m[id] = raw
	return nil
}

// --- helpers ---

func recvT(t *testing.T, ch <-chan chat.IncomingMessage, d time.Duration) chat.IncomingMessage {
	t.Helper()
	select {
	case m, ok := <-ch:
		if !ok {
			t.Fatal("канал входящих закрыт")
		}
		return m
	case <-time.After(d):
		t.Fatal("таймаут ожидания сообщения")
		return chat.IncomingMessage{}
	}
}

func waitEncrypted(t *testing.T, s chat.Securable, peer string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if s.SecurityState(peer).Active {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("OTR-сессия с %s не установилась за отведённое время", peer)
}

// setupPair поднимает два OTR-слоя поверх парного транспорта, подключает их и возвращает
// каналы входящих, Securable-управление и записанные «провода».
func setupPair(t *testing.T) (aTr, bTr chat.Transport, aCh, bCh <-chan chat.IncomingMessage, aRec, bRec *recorder) {
	t.Helper()
	aPipe, bPipe := pipePair("alice@example.com", "bob@example.com")
	ks := newMemKeyStore()
	var err error
	aTr, err = Factory(constFactory(aPipe), ks)(chat.Account{ID: "a", JID: "alice@example.com"})
	if err != nil {
		t.Fatalf("create alice: %v", err)
	}
	bTr, err = Factory(constFactory(bPipe), ks)(chat.Account{ID: "b", JID: "bob@example.com"})
	if err != nil {
		t.Fatalf("create bob: %v", err)
	}
	ctx := context.Background()
	if aCh, err = aTr.Connect(ctx); err != nil {
		t.Fatalf("connect alice: %v", err)
	}
	if bCh, err = bTr.Connect(ctx); err != nil {
		t.Fatalf("connect bob: %v", err)
	}
	return aTr, bTr, aCh, bCh, aPipe.rec, bPipe.rec
}

func hasOTRWire(wires []string) bool {
	for _, w := range wires {
		if strings.HasPrefix(w, "?OTR") {
			return true
		}
	}
	return false
}

func leakedPlaintext(wires []string, plain string) bool {
	for _, w := range wires {
		if strings.Contains(w, plain) {
			return true
		}
	}
	return false
}

// --- тесты ---

// TestEndToEnd — явный старт OTR, AKE, обмен 1:1 в обе стороны, шифрование «на проводе»,
// совпадение отпечатков.
func TestEndToEnd(t *testing.T) {
	aTr, bTr, aCh, bCh, aRec, _ := setupPair(t)
	defer aTr.Close()
	defer bTr.Close()
	ctx := context.Background()

	aSec := aTr.(chat.Securable)
	bSec := bTr.(chat.Securable)

	if err := aSec.StartSecure(ctx, "bob@example.com"); err != nil {
		t.Fatalf("StartSecure: %v", err)
	}
	waitEncrypted(t, aSec, "bob@example.com")
	waitEncrypted(t, bSec, "alice@example.com")

	// A → B
	if err := aTr.Send(ctx, "bob@example.com", "секрет А→Б"); err != nil {
		t.Fatalf("Send A→B: %v", err)
	}
	if got := recvT(t, bCh, 5*time.Second); got.Body != "секрет А→Б" {
		t.Errorf("B получил %q, ожидалось %q", got.Body, "секрет А→Б")
	}

	// B → A
	if err := bTr.Send(ctx, "alice@example.com", "ответ Б→А"); err != nil {
		t.Fatalf("Send B→A: %v", err)
	}
	if got := recvT(t, aCh, 5*time.Second); got.Body != "ответ Б→А" {
		t.Errorf("A получил %q, ожидалось %q", got.Body, "ответ Б→А")
	}

	// На проводе — OTR-шифртекст, а не открытый текст.
	wires := aRec.all()
	if !hasOTRWire(wires) {
		t.Error("на проводе не видно OTR-сообщений (?OTR...)")
	}
	if leakedPlaintext(wires, "секрет А→Б") {
		t.Error("открытый текст утёк на провод — requireEncryption не сработала")
	}

	// Отпечатки: наш у одного = их у другого.
	as := aSec.SecurityState("bob@example.com")
	bs := bSec.SecurityState("alice@example.com")
	if !as.Active || !bs.Active {
		t.Fatalf("ожидалось Active у обоих: a=%+v b=%+v", as, bs)
	}
	if as.OurFingerprint == "" || bs.OurFingerprint == "" {
		t.Error("пустой собственный отпечаток")
	}
	if as.TheirFingerprint != bs.OurFingerprint {
		t.Errorf("отпечаток Б у А (%s) != собственный отпечаток Б (%s)", as.TheirFingerprint, bs.OurFingerprint)
	}
	if bs.TheirFingerprint != as.OurFingerprint {
		t.Errorf("отпечаток А у Б (%s) != собственный отпечаток А (%s)", bs.TheirFingerprint, as.OurFingerprint)
	}
}

func TestConnectContextOnlyBoundsHandshake(t *testing.T) {
	aPipe, bPipe := pipePair("alice@example.com", "bob@example.com")
	ks := newMemKeyStore()
	aTr, err := Factory(constFactory(aPipe), ks)(chat.Account{ID: "a", JID: "alice@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	bTr, err := Factory(constFactory(bPipe), ks)(chat.Account{ID: "b", JID: "bob@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	defer aTr.Close()
	defer bTr.Close()

	connectCtx, cancelConnect := context.WithCancel(context.Background())
	if _, err := aTr.Connect(connectCtx); err != nil {
		t.Fatal(err)
	}
	cancelConnect() // успешный Connect передал ownership соединения транспорту
	if _, err := bTr.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := aTr.(chat.Securable).StartSecure(context.Background(), "bob@example.com"); err != nil {
		t.Fatal(err)
	}
	waitEncrypted(t, aTr.(chat.Securable), "bob@example.com")
	waitEncrypted(t, bTr.(chat.Securable), "alice@example.com")
}

// TestAutoStartOnSend — без явного StartSecure первая попытка инициирует AKE, но не ставит
// пользовательское тело в скрытую очередь. После AKE отправку нужно явно повторить.
func TestAutoStartOnSend(t *testing.T) {
	aTr, bTr, _, bCh, aRec, _ := setupPair(t)
	defer aTr.Close()
	defer bTr.Close()
	ctx := context.Background()

	if err := aTr.Send(ctx, "bob@example.com", "авто-секрет"); !errors.Is(err, chat.ErrSecureSessionPending) {
		t.Fatalf("первая Send: %v, ожидался ErrSecureSessionPending", err)
	}
	waitEncrypted(t, aTr.(chat.Securable), "bob@example.com")
	waitEncrypted(t, bTr.(chat.Securable), "alice@example.com")
	if err := aTr.Send(ctx, "bob@example.com", "авто-секрет"); err != nil {
		t.Fatalf("повторная Send: %v", err)
	}
	got := recvT(t, bCh, 10*time.Second)
	if got.Body != "авто-секрет" {
		t.Errorf("B получил %q, ожидалось %q", got.Body, "авто-секрет")
	}
	if leakedPlaintext(aRec.all(), "авто-секрет") {
		t.Error("открытый текст утёк на провод до установления сессии")
	}
	if !bTr.(chat.Securable).SecurityState("alice@example.com").Active {
		t.Error("после обмена сессия Б не помечена как зашифрованная")
	}
}

func waitSMP(t *testing.T, s chat.Securable, peer string, want chat.SMPStatus) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if s.SecurityState(peer).SMP == want {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("SMP с %s не достиг статуса %d (текущий %d)", peer, want, s.SecurityState(peer).SMP)
}

// establishOTR поднимает OTR-сессию между сторонами пары и ждёт шифрования.
func establishOTR(t *testing.T, aSec, bSec chat.Securable) {
	t.Helper()
	if err := aSec.StartSecure(context.Background(), "bob@example.com"); err != nil {
		t.Fatalf("StartSecure: %v", err)
	}
	waitEncrypted(t, aSec, "bob@example.com")
	waitEncrypted(t, bSec, "alice@example.com")
}

// TestSMPSuccess — успешная верификация: совпадающий секрет даёт SMPSuccess у обеих сторон,
// вопрос инициатора виден отвечающему.
func TestSMPSuccess(t *testing.T) {
	aTr, bTr, _, _, _, _ := setupPair(t)
	defer aTr.Close()
	defer bTr.Close()
	ctx := context.Background()
	aSec := aTr.(chat.Securable)
	bSec := bTr.(chat.Securable)
	establishOTR(t, aSec, bSec)

	if err := aSec.StartSMP(ctx, "bob@example.com", "наш город?", "одесса"); err != nil {
		t.Fatalf("StartSMP: %v", err)
	}
	waitSMP(t, bSec, "alice@example.com", chat.SMPAwaitingSecret)
	if q := bSec.SecurityState("alice@example.com").SMPQuestion; q != "наш город?" {
		t.Errorf("вопрос у отвечающего = %q, ожидалось %q", q, "наш город?")
	}
	if err := bSec.ProvideSMPSecret(ctx, "alice@example.com", "одесса"); err != nil {
		t.Fatalf("ProvideSMPSecret: %v", err)
	}
	waitSMP(t, aSec, "bob@example.com", chat.SMPSuccess)
	waitSMP(t, bSec, "alice@example.com", chat.SMPSuccess)
}

// TestSMPFailure — несовпадающий секрет даёт SMPFailure у обеих сторон.
func TestSMPFailure(t *testing.T) {
	aTr, bTr, _, _, _, _ := setupPair(t)
	defer aTr.Close()
	defer bTr.Close()
	ctx := context.Background()
	aSec := aTr.(chat.Securable)
	bSec := bTr.(chat.Securable)
	establishOTR(t, aSec, bSec)

	if err := aSec.StartSMP(ctx, "bob@example.com", "", "правильный"); err != nil {
		t.Fatalf("StartSMP: %v", err)
	}
	waitSMP(t, bSec, "alice@example.com", chat.SMPAwaitingSecret)
	if err := bSec.ProvideSMPSecret(ctx, "alice@example.com", "неправильный"); err != nil {
		t.Fatalf("ProvideSMPSecret: %v", err)
	}
	waitSMP(t, aSec, "bob@example.com", chat.SMPFailure)
	waitSMP(t, bSec, "alice@example.com", chat.SMPFailure)
}

// TestLoopbackNotSecurable — базовый loopback-транспорт НЕ реализует Securable
// (E2E должно быть недоступно без OTR-слоя).
func TestLoopbackNotSecurable(t *testing.T) {
	tr, _ := chat.NewLoopbackTransport(chat.Account{JID: "x@example.com"})
	if _, ok := tr.(chat.Securable); ok {
		t.Error("loopback не должен реализовывать chat.Securable")
	}
}

// notifyInner — внутренний транспорт с chat.SelfNotifier, фиксирующий полученные тела.
type notifyInner struct {
	mu         sync.Mutex
	ch         chan chat.IncomingMessage
	selfBodies []string
	sent       []string
}

func (n *notifyInner) Connect(context.Context) (<-chan chat.IncomingMessage, error) {
	n.ch = make(chan chat.IncomingMessage, 4)
	return n.ch, nil
}
func (n *notifyInner) Send(_ context.Context, _, body string) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.sent = append(n.sent, body)
	return nil
}
func (n *notifyInner) Close() error {
	if n.ch != nil {
		close(n.ch)
	}
	return nil
}
func (n *notifyInner) NotifySelf(_ context.Context, body string) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.selfBodies = append(n.selfBodies, body)
	return nil
}

// TestNotifySelfBypassesOTR — уведомление себе уходит во внутренний транспорт плейнтекстом,
// в обход OTR (не через Send и без ?OTR-обёртки).
func TestNotifySelfBypassesOTR(t *testing.T) {
	inner := &notifyInner{}
	tr, err := Factory(constFactory(inner), newMemKeyStore())(chat.Account{ID: "a", JID: "me@example.com"})
	if err != nil {
		t.Fatalf("Factory: %v", err)
	}
	if _, err := tr.Connect(context.Background()); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer tr.Close()

	sn, ok := tr.(chat.SelfNotifier)
	if !ok {
		t.Fatal("OTR-слой должен реализовывать chat.SelfNotifier")
	}
	if err := sn.NotifySelf(context.Background(), "напоминание о ротации"); err != nil {
		t.Fatalf("NotifySelf: %v", err)
	}

	inner.mu.Lock()
	bodies := append([]string(nil), inner.selfBodies...)
	sent := append([]string(nil), inner.sent...)
	inner.mu.Unlock()

	if len(bodies) != 1 || bodies[0] != "напоминание о ротации" {
		t.Fatalf("внутренний транспорт получил self-тела %v, ожидалось [напоминание о ротации]", bodies)
	}
	if len(sent) != 0 {
		t.Errorf("NotifySelf не должен идти через Send/OTR, но Send вызван: %v", sent)
	}
	if strings.HasPrefix(bodies[0], "?OTR") {
		t.Error("тело self-уведомления обёрнуто в OTR — обход не сработал")
	}
}

// TestNotifySelfUnsupported — если внутренний транспорт не умеет NotifySelf, OTR-слой
// возвращает ErrSelfNotifyUnsupported (а не молча шифрует).
func TestNotifySelfUnsupported(t *testing.T) {
	plain, _ := pipePair("me@example.com", "other@example.com")
	tr, err := Factory(constFactory(plain), newMemKeyStore())(chat.Account{ID: "a", JID: "me@example.com"})
	if err != nil {
		t.Fatalf("Factory: %v", err)
	}
	sn := tr.(chat.SelfNotifier)
	if err := sn.NotifySelf(context.Background(), "x"); err != chat.ErrSelfNotifyUnsupported {
		t.Fatalf("ожидалось ErrSelfNotifyUnsupported, получено %v", err)
	}
}
