//go:build integration

// Живая проверка E2E OTRv3 поверх НАСТОЯЩЕГО XMPP-сервера: два аккаунта (alice/bob) с OTR-слоем
// над реальным транспортом internal/chat/xmpp обмениваются зашифрованными сообщениями через
// запущенный сервер. Не входит в обычный `go test` (нужен тег `integration`).
//
// Запуск (тот же сервер, что и для xmpp-тестов):
//
//	eval "$(./internal/chat/xmpp/testserver.sh up)"
//	go test -tags integration -race -count=1 ./internal/chat/otr/
//	./internal/chat/xmpp/testserver.sh down
//
// Использует те же переменные FOXHOLE_XMPP_* (см. transport_integration_test.go).
package otr

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"sync"
	"testing"
	"time"

	"foxhole/internal/chat"
	"foxhole/internal/chat/xmpp"
)

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// startLocalSOCKS поднимает одноразовый SOCKS5 proxy для живого локального ejabberd. Так
// integration-тест проходит через тот же обязательный Tor-dialer интерфейс, не добавляя в
// production Config способ прямого clearnet-подключения.
func startLocalSOCKS(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var connsMu sync.Mutex
	conns := make(map[net.Conn]struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			connsMu.Lock()
			conns[conn] = struct{}{}
			connsMu.Unlock()
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				defer func() {
					connsMu.Lock()
					delete(conns, conn)
					connsMu.Unlock()
				}()
				handleTestSOCKS(conn)
			}(conn)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		<-done
		connsMu.Lock()
		for conn := range conns {
			_ = conn.Close()
		}
		connsMu.Unlock()
		wg.Wait()
	})
	return ln.Addr().String()
}

func handleTestSOCKS(client net.Conn) {
	defer client.Close()
	var greeting [2]byte
	if _, err := io.ReadFull(client, greeting[:]); err != nil || greeting[0] != 5 {
		return
	}
	methods := make([]byte, int(greeting[1]))
	if _, err := io.ReadFull(client, methods); err != nil {
		return
	}
	if _, err := client.Write([]byte{5, 0}); err != nil {
		return
	}
	var request [4]byte
	if _, err := io.ReadFull(client, request[:]); err != nil || request[0] != 5 || request[1] != 1 {
		return
	}
	host, err := readTestSOCKSHost(client, request[3])
	if err != nil {
		return
	}
	var portBytes [2]byte
	if _, err := io.ReadFull(client, portBytes[:]); err != nil {
		return
	}
	upstream, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(portBytes[:])))), 5*time.Second)
	if err != nil {
		_, _ = client.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer upstream.Close()
	if _, err := client.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	copied := make(chan struct{})
	go func() {
		_, _ = io.Copy(upstream, client)
		if tcp, ok := upstream.(*net.TCPConn); ok {
			_ = tcp.CloseWrite()
		}
		close(copied)
	}()
	_, _ = io.Copy(client, upstream)
	<-copied
}

func readTestSOCKSHost(r io.Reader, atyp byte) (string, error) {
	switch atyp {
	case 1:
		buf := make([]byte, net.IPv4len)
		_, err := io.ReadFull(r, buf)
		return net.IP(buf).String(), err
	case 3:
		var size [1]byte
		if _, err := io.ReadFull(r, size[:]); err != nil {
			return "", err
		}
		buf := make([]byte, int(size[0]))
		_, err := io.ReadFull(r, buf)
		return string(buf), err
	case 4:
		buf := make([]byte, net.IPv6len)
		_, err := io.ReadFull(r, buf)
		return net.IP(buf).String(), err
	default:
		return "", fmt.Errorf("неподдерживаемый SOCKS atyp: %d", atyp)
	}
}

// liveDialer возвращает фабрику OTR-над-XMPP транспортов и домен. Пропускает тест, если сервер
// не сконфигурирован.
func liveDialer(t *testing.T) (func(jid, pass string) chat.Transport, string) {
	t.Helper()
	addr := os.Getenv("FOXHOLE_XMPP_ADDR")
	if addr == "" {
		t.Skip("FOXHOLE_XMPP_ADDR не задан — пропуск (поднимите сервер через xmpp/testserver.sh)")
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("неверный FOXHOLE_XMPP_ADDR %q: %v", addr, err)
	}
	p, _ := strconv.Atoi(port)
	socksAddr := os.Getenv("FOXHOLE_XMPP_TOR_SOCKS")
	if socksAddr == "" {
		socksAddr = startLocalSOCKS(t)
	}

	var tlsCfg *tls.Config
	if ca := os.Getenv("FOXHOLE_XMPP_CACERT"); ca != "" {
		pem, err := os.ReadFile(ca)
		if err != nil {
			t.Fatalf("чтение CACERT: %v", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			t.Fatalf("CACERT не содержит валидных сертификатов")
		}
		tlsCfg = &tls.Config{RootCAs: pool}
	}

	ks := newMemKeyStore() // ключи различаются по ID учётки (jid)
	dial := func(jid, pass string) chat.Transport {
		f := Factory(xmpp.Factory(xmpp.Config{TLSConfig: tlsCfg, TorSOCKS: socksAddr}), ks)
		tr, err := f(chat.Account{ID: jid, JID: jid, Password: pass, Server: host, Port: p})
		if err != nil {
			t.Fatalf("create %s: %v", jid, err)
		}
		return tr
	}
	return dial, env("FOXHOLE_XMPP_DOMAIN", "localhost")
}

func TestLiveOTROverXMPP(t *testing.T) {
	dial, domain := liveDialer(t)
	// Отдельная пара аккаунтов (testserver.sh их регистрирует и экспортирует), чтобы тест
	// не пересекался с пакетом xmpp при параллельном прогоне на общем сервере.
	aJID := env("FOXHOLE_XMPP_OTR_USER_A", "otra") + "@" + domain
	bJID := env("FOXHOLE_XMPP_OTR_USER_B", "otrb") + "@" + domain
	passA := env("FOXHOLE_XMPP_OTR_PASS_A", "s3cret-otra")
	passB := env("FOXHOLE_XMPP_OTR_PASS_B", "s3cret-otrb")

	ctx := context.Background()
	aTr := dial(aJID, passA)
	defer aTr.Close()
	bTr := dial(bJID, passB)
	defer bTr.Close()

	aCh, err := aTr.Connect(ctx)
	if err != nil {
		t.Fatalf("connect alice: %v", err)
	}
	bCh, err := bTr.Connect(ctx)
	if err != nil {
		t.Fatalf("connect bob: %v", err)
	}
	time.Sleep(500 * time.Millisecond) // дать серверу обработать presence обоих

	aSec := aTr.(chat.Securable)
	bSec := bTr.(chat.Securable)

	if err := aSec.StartSecure(ctx, bJID); err != nil {
		t.Fatalf("StartSecure: %v", err)
	}
	waitEncrypted(t, aSec, bJID)
	waitEncrypted(t, bSec, aJID)

	// Обмен в обе стороны через живой сервер, тела шифруются OTR.
	if err := aTr.Send(ctx, bJID, "live-otr A→B"); err != nil {
		t.Fatalf("Send A→B: %v", err)
	}
	if got := recvT(t, bCh, 15*time.Second); got.Body != "live-otr A→B" {
		t.Errorf("B получил %q, ожидалось %q", got.Body, "live-otr A→B")
	}
	if err := bTr.Send(ctx, aJID, "live-otr B→A"); err != nil {
		t.Fatalf("Send B→A: %v", err)
	}
	if got := recvT(t, aCh, 15*time.Second); got.Body != "live-otr B→A" {
		t.Errorf("A получил %q, ожидалось %q", got.Body, "live-otr B→A")
	}

	// Отпечатки сходятся крест-накрест.
	as := aSec.SecurityState(bJID)
	bs := bSec.SecurityState(aJID)
	if !as.Active || !bs.Active {
		t.Fatalf("ожидалось Active у обоих: a=%+v b=%+v", as, bs)
	}
	if as.TheirFingerprint != bs.OurFingerprint || bs.TheirFingerprint != as.OurFingerprint {
		t.Errorf("отпечатки не сходятся: a=%+v b=%+v", as, bs)
	}
}

// TestLiveSMPOverXMPP — SMP-верификация личности поверх OTR через живой XMPP-сервер.
func TestLiveSMPOverXMPP(t *testing.T) {
	dial, domain := liveDialer(t)
	aJID := env("FOXHOLE_XMPP_OTR_USER_A", "otra") + "@" + domain
	bJID := env("FOXHOLE_XMPP_OTR_USER_B", "otrb") + "@" + domain
	passA := env("FOXHOLE_XMPP_OTR_PASS_A", "s3cret-otra")
	passB := env("FOXHOLE_XMPP_OTR_PASS_B", "s3cret-otrb")

	ctx := context.Background()
	aTr := dial(aJID, passA)
	defer aTr.Close()
	bTr := dial(bJID, passB)
	defer bTr.Close()
	if _, err := aTr.Connect(ctx); err != nil {
		t.Fatalf("connect alice: %v", err)
	}
	if _, err := bTr.Connect(ctx); err != nil {
		t.Fatalf("connect bob: %v", err)
	}
	time.Sleep(500 * time.Millisecond)

	aSec := aTr.(chat.Securable)
	bSec := bTr.(chat.Securable)

	// Установить OTR.
	if err := aSec.StartSecure(ctx, bJID); err != nil {
		t.Fatalf("StartSecure: %v", err)
	}
	waitEncrypted(t, aSec, bJID)
	waitEncrypted(t, bSec, aJID)

	// SMP с совпадающим секретом → обе стороны подтверждены.
	if err := aSec.StartSMP(ctx, bJID, "общий вопрос?", "общий-секрет"); err != nil {
		t.Fatalf("StartSMP: %v", err)
	}
	waitSMP(t, bSec, aJID, chat.SMPAwaitingSecret)
	if q := bSec.SecurityState(aJID).SMPQuestion; q != "общий вопрос?" {
		t.Errorf("вопрос у B = %q, ожидалось %q", q, "общий вопрос?")
	}
	if err := bSec.ProvideSMPSecret(ctx, aJID, "общий-секрет"); err != nil {
		t.Fatalf("ProvideSMPSecret: %v", err)
	}
	waitSMP(t, aSec, bJID, chat.SMPSuccess)
	waitSMP(t, bSec, aJID, chat.SMPSuccess)
}

// TestLiveOTRNotifySelf — служебное уведомление себе проходит через ВЕСЬ живой стек
// (OTR-слой → реальный XMPP) в обход OTR: второй ресурс той же учётки получает плейнтекст, а не
// OTR-шифртекст. Это сетевой путь напоминаний о ротации при -transport xmpp (где OTR включён).
func TestLiveOTRNotifySelf(t *testing.T) {
	dial, domain := liveDialer(t)
	jid := env("FOXHOLE_XMPP_OTR_USER_A", "otra") + "@" + domain
	pass := env("FOXHOLE_XMPP_OTR_PASS_A", "s3cret-otra")

	ctx := context.Background()
	sender := dial(jid, pass) // первый ресурс — отправитель
	defer sender.Close()
	other := dial(jid, pass) // второй ресурс той же учётки — получатель
	defer other.Close()

	if _, err := sender.Connect(ctx); err != nil {
		t.Fatalf("connect sender: %v", err)
	}
	otherCh, err := other.Connect(ctx)
	if err != nil {
		t.Fatalf("connect other: %v", err)
	}
	time.Sleep(500 * time.Millisecond) // дать серверу обработать presence обоих ресурсов

	sn, ok := sender.(chat.SelfNotifier)
	if !ok {
		t.Fatal("OTR-слой должен реализовывать chat.SelfNotifier")
	}
	const body = "🔑 напоминание себе через OTR-слой"
	if err := sn.NotifySelf(ctx, body); err != nil {
		t.Fatalf("NotifySelf: %v", err)
	}

	// Тело приходит ОТКРЫТЫМ (== body), а не как ?OTR-шифртекст — обход OTR подтверждён вживую.
	got := recvT(t, otherCh, 15*time.Second)
	if got.Body != body {
		t.Errorf("второй ресурс получил %q, ожидалось %q (плейнтекст, не OTR)", got.Body, body)
	}
}
