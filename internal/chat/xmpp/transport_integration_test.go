//go:build integration

// Интеграционные тесты XMPP-транспорта против ЖИВОГО сервера. Не входят в обычный
// `go test ./...` (нужен build-tag `integration`) и требуют запущенного XMPP-сервера.
//
// Запуск (см. internal/chat/xmpp/testserver.sh, который поднимает ejabberd в контейнере
// и печатает нужные переменные):
//
//	eval "$(./internal/chat/xmpp/testserver.sh up)"
//	go test -tags integration -race -count=1 ./internal/chat/xmpp/
//	./internal/chat/xmpp/testserver.sh down
//
// Переменные окружения:
//
//	FOXHOLE_XMPP_ADDR    host:port сервера (напр. 127.0.0.1:5222)
//	FOXHOLE_XMPP_DOMAIN  доменная часть JID / vhost (напр. localhost)
//	FOXHOLE_XMPP_CACERT  путь к PEM-сертификату для доверия (pinning самоподписанного)
//	FOXHOLE_XMPP_TOR_SOCKS  настоящий Tor SOCKS endpoint; без него локальный testserver
//	FOXHOLE_XMPP_USER_A / FOXHOLE_XMPP_PASS_A  первая учётка (localpart, пароль)
//	FOXHOLE_XMPP_USER_B / FOXHOLE_XMPP_PASS_B  вторая учётка
//
// Если FOXHOLE_XMPP_ADDR не задан — тесты пропускаются.
package xmpp

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"foxhole/internal/chat"
)

type liveEnv struct {
	host, port                 string
	domain                     string
	tls                        *tls.Config
	userA, passA, userB, passB string
}

func loadEnv(t *testing.T) liveEnv {
	t.Helper()
	addr := os.Getenv("FOXHOLE_XMPP_ADDR")
	if addr == "" {
		t.Skip("FOXHOLE_XMPP_ADDR не задан — пропуск интеграционных тестов (поднимите сервер через testserver.sh)")
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("неверный FOXHOLE_XMPP_ADDR %q: %v", addr, err)
	}
	e := liveEnv{
		host:   host,
		port:   port,
		domain: getenvDefault("FOXHOLE_XMPP_DOMAIN", "localhost"),
		userA:  getenvDefault("FOXHOLE_XMPP_USER_A", "alice"),
		passA:  getenvDefault("FOXHOLE_XMPP_PASS_A", "s3cret-alice"),
		userB:  getenvDefault("FOXHOLE_XMPP_USER_B", "bob"),
		passB:  getenvDefault("FOXHOLE_XMPP_PASS_B", "s3cret-bob"),
	}
	if ca := os.Getenv("FOXHOLE_XMPP_CACERT"); ca != "" {
		pem, err := os.ReadFile(ca)
		if err != nil {
			t.Fatalf("чтение FOXHOLE_XMPP_CACERT: %v", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			t.Fatalf("FOXHOLE_XMPP_CACERT %q не содержит валидных сертификатов", ca)
		}
		e.tls = &tls.Config{RootCAs: pool}
	}
	return e
}

func getenvDefault(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func (e liveEnv) jid(local string) string { return local + "@" + e.domain }

// FOXHOLE_XMPP_TOR_SOCKS включает настоящий Tor-путь вместо локального testserver.
func (e liveEnv) config() Config {
	cfg := Config{TLSConfig: e.tls, TorSOCKS: os.Getenv("FOXHOLE_XMPP_TOR_SOCKS")}
	if cfg.TorSOCKS == "" {
		cfg.directDialer = &net.Dialer{Timeout: 20 * time.Second}
	}
	return cfg
}

// dial создаёт и подключает транспорт для учётки, возвращает канал входящих.
func (e liveEnv) dial(t *testing.T, local, pass string) (chat.Transport, <-chan chat.IncomingMessage) {
	t.Helper()
	port, _ := strconv.Atoi(e.port)
	factory := Factory(e.config())
	tr, err := factory(chat.Account{
		JID:      e.jid(local),
		Password: pass,
		Server:   e.host,
		Port:     port,
		UseTor:   true, // legacy-поле; прямой dialer внедряет только тест этого пакета
	})
	if err != nil {
		t.Fatalf("factory(%s): %v", local, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	ch, err := tr.Connect(ctx)
	if err != nil {
		t.Fatalf("Connect(%s): %v", local, err)
	}
	return tr, ch
}

// recv ждёт сообщение из канала не дольше timeout.
func recv(t *testing.T, ch <-chan chat.IncomingMessage, timeout time.Duration) chat.IncomingMessage {
	t.Helper()
	select {
	case m, ok := <-ch:
		if !ok {
			t.Fatal("канал входящих закрыт (соединение разорвано) до получения сообщения")
		}
		return m
	case <-time.After(timeout):
		t.Fatalf("сообщение не получено за %s", timeout)
		return chat.IncomingMessage{}
	}
}

// send отправляет с таймаутом.
func send(t *testing.T, tr chat.Transport, peer, body string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := tr.Send(ctx, peer, body); err != nil {
		t.Fatalf("Send→%s: %v", peer, err)
	}
}

// TestLiveConnectAndExchange — основной сценарий: подключение обоих (STARTTLS+SASL+presence),
// отправка/приём 1:1 в обе стороны.
func TestLiveConnectAndExchange(t *testing.T) {
	e := loadEnv(t)

	aTr, aCh := e.dial(t, e.userA, e.passA)
	defer aTr.Close()
	bTr, bCh := e.dial(t, e.userB, e.passB)
	defer bTr.Close()

	// Дать серверу обработать presence обоих, прежде чем слать (маршрутизация на bare JID
	// доходит до available-ресурса — фактически это и проверяет presence).
	time.Sleep(500 * time.Millisecond)

	// A → B
	const bodyAB = "привет от alice — A→B 🦊"
	send(t, aTr, e.jid(e.userB), bodyAB)
	got := recv(t, bCh, 10*time.Second)
	if got.Body != bodyAB {
		t.Errorf("B получил тело %q, ожидалось %q", got.Body, bodyAB)
	}
	if got.Peer != e.jid(e.userA) {
		t.Errorf("B получил от %q, ожидалось bare JID %q", got.Peer, e.jid(e.userA))
	}

	// B → A
	const bodyBA = "ответ от bob — B→A"
	send(t, bTr, e.jid(e.userA), bodyBA)
	got = recv(t, aCh, 10*time.Second)
	if got.Body != bodyBA {
		t.Errorf("A получил тело %q, ожидалось %q", got.Body, bodyBA)
	}
	if got.Peer != e.jid(e.userB) {
		t.Errorf("A получил от %q, ожидалось bare JID %q", got.Peer, e.jid(e.userB))
	}
}

// TestLiveNotifySelf — служебное уведомление себе (chat.SelfNotifier): сообщение, отправленное
// на собственный bare JID одним ресурсом учётки, доходит до её второго ресурса. Это сетевой путь
// напоминаний о ротации (foxholed -rotation-notify-xmpp).
func TestLiveNotifySelf(t *testing.T) {
	e := loadEnv(t)

	sender, _ := e.dial(t, e.userA, e.passA) // первый ресурс alice — отправитель
	defer sender.Close()
	other, otherCh := e.dial(t, e.userA, e.passA) // второй ресурс alice — получатель
	defer other.Close()

	// Дать серверу обработать presence обоих ресурсов (маршрутизация на bare JID идёт на
	// available-ресурсы).
	time.Sleep(500 * time.Millisecond)

	sn, ok := sender.(chat.SelfNotifier)
	if !ok {
		t.Fatal("XMPP-транспорт должен реализовывать chat.SelfNotifier")
	}
	const body = "🔑 напоминание себе — A→A"
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := sn.NotifySelf(ctx, body); err != nil {
		t.Fatalf("NotifySelf: %v", err)
	}

	got := recv(t, otherCh, 10*time.Second)
	if got.Body != body {
		t.Errorf("второй ресурс получил тело %q, ожидалось %q", got.Body, body)
	}
	if got.Peer != e.jid(e.userA) {
		t.Errorf("отправитель %q, ожидался свой bare JID %q", got.Peer, e.jid(e.userA))
	}
}

// TestLiveWrongPassword — неверный пароль => SASL-ошибка на Connect.
func TestLiveWrongPassword(t *testing.T) {
	e := loadEnv(t)
	port, _ := strconv.Atoi(e.port)
	factory := Factory(e.config())
	tr, err := factory(chat.Account{
		JID: e.jid(e.userA), Password: "definitely-wrong-password",
		Server: e.host, Port: port,
	})
	if err != nil {
		t.Fatalf("factory: %v", err)
	}
	defer tr.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if _, err := tr.Connect(ctx); err == nil {
		t.Fatal("ожидалась ошибка аутентификации при неверном пароле, получили nil")
	} else if !strings.Contains(err.Error(), "not-authorized") && err.Error() != "Invalid username or password" {
		// Mellium возвращает серверный SASL <text>, если он присутствует,
		// вместо имени condition. ejabberd использует именно этот текст.
		t.Fatalf("ожидался отказ SASL, а не ошибка сети/TLS: %v", err)
	}
}

// TestLiveReconnect — после Close можно подключиться заново и продолжить переписку.
func TestLiveReconnect(t *testing.T) {
	e := loadEnv(t)

	bTr, bCh := e.dial(t, e.userB, e.passB)
	defer bTr.Close()

	aTr1, _ := e.dial(t, e.userA, e.passA)
	if err := aTr1.Close(); err != nil {
		t.Fatalf("первый Close: %v", err)
	}

	aTr2, _ := e.dial(t, e.userA, e.passA)
	defer aTr2.Close()
	time.Sleep(500 * time.Millisecond)

	const body = "после реконнекта"
	send(t, aTr2, e.jid(e.userB), body)
	got := recv(t, bCh, 10*time.Second)
	if got.Body != body {
		t.Errorf("после реконнекта B получил %q, ожидалось %q", got.Body, body)
	}
}
