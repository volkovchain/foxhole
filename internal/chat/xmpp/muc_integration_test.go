//go:build integration

// Интеграционные тесты MUC (групповые чаты, XEP-0045) против ЖИВОГО сервера. Build-tag
// `integration`; поднимается через testserver.sh (ejabberd с mod_muc на conference.<domain>).
//
//	eval "$(./internal/chat/xmpp/testserver.sh up)"
//	go test -tags integration -race -count=1 ./internal/chat/xmpp/
//	./internal/chat/xmpp/testserver.sh down
//
// Переменные: FOXHOLE_XMPP_MUC_USER_A/PASS_A, _USER_B/PASS_B, FOXHOLE_XMPP_MUC_DOMAIN
// (по умолчанию conference.<FOXHOLE_XMPP_DOMAIN>).
package xmpp

import (
	"context"
	"fmt"
	"testing"
	"time"

	"foxhole/internal/chat"
)

// TestLiveMUC — полный сценарий группового чата против живого ejabberd: создание+заход (с
// разблокировкой instant-room), взаимная видимость участников, обмен групповым сообщением (с
// корректным ником и направлением через отражение), смена темы владельцем, выход участника.
func TestLiveMUC(t *testing.T) {
	e := loadEnv(t)
	userA := getenvDefault("FOXHOLE_XMPP_MUC_USER_A", "muca")
	passA := getenvDefault("FOXHOLE_XMPP_MUC_PASS_A", "s3cret-muca")
	userB := getenvDefault("FOXHOLE_XMPP_MUC_USER_B", "mucb")
	passB := getenvDefault("FOXHOLE_XMPP_MUC_PASS_B", "s3cret-mucb")
	mucDomain := getenvDefault("FOXHOLE_XMPP_MUC_DOMAIN", "conference."+e.domain)
	// Уникальное имя комнаты на прогон — чтобы не зацепить возможную залипшую (locked) комнату.
	room := fmt.Sprintf("foxhole-muc-%d@%s", time.Now().UnixNano(), mucDomain)

	aTr, aCh := e.dial(t, userA, passA)
	defer aTr.Close()
	bTr, bCh := e.dial(t, userB, passB)
	defer bTr.Close()

	aGC, ok := aTr.(chat.GroupChat)
	if !ok {
		t.Fatal("транспорт A не реализует chat.GroupChat")
	}
	bGC, ok := bTr.(chat.GroupChat)
	if !ok {
		t.Fatal("транспорт B не реализует chat.GroupChat")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// alpha создаёт комнату (станет owner) и заходит.
	if err := aGC.JoinRoom(ctx, room, "alpha"); err != nil {
		t.Fatalf("alpha JoinRoom: %v", err)
	}
	time.Sleep(time.Second) // дать комнате разблокироваться (instant room) до захода второго

	if err := bGC.JoinRoom(ctx, room, "beta"); err != nil {
		t.Fatalf("beta JoinRoom: %v", err)
	}
	time.Sleep(time.Second) // дать presence участников распространиться

	// Регрессия: presence комнаты НЕ должно осесть в 1:1-roster как «контакт».
	if rost, ok := aTr.(chat.Roster); ok {
		for _, c := range rost.Contacts() {
			if c.JID == room {
				t.Fatalf("комната просочилась в roster как контакт: %+v", rost.Contacts())
			}
		}
	}

	// Взаимная видимость: alpha видит себя и beta.
	if occ := aGC.Occupants(room); !hasNick(occ, "alpha", true) || !hasNick(occ, "beta", false) {
		t.Fatalf("alpha видит участников неполно: %+v", occ)
	}
	if occ := bGC.Occupants(room); !hasNick(occ, "beta", true) || !hasNick(occ, "alpha", false) {
		t.Fatalf("beta видит участников неполно: %+v", occ)
	}

	// alpha → комната; beta получает (Nick=alpha, не Out), alpha получает своё отражение (Out).
	const body = "привет, команда 🦊"
	if err := aGC.SendRoom(ctx, room, body); err != nil {
		t.Fatalf("SendRoom: %v", err)
	}
	bg := recv(t, bCh, 10*time.Second)
	if !bg.Room || bg.Body != body || bg.Nick != "alpha" || bg.Peer != room || bg.Out {
		t.Fatalf("beta получил неожиданное групповое сообщение: %+v", bg)
	}
	ag := recv(t, aCh, 10*time.Second)
	if !ag.Room || !ag.Out || ag.Nick != "alpha" || ag.Body != body {
		t.Fatalf("alpha не получил корректное отражение своего сообщения: %+v", ag)
	}

	// alpha (owner) меняет тему — beta видит обновление.
	if err := aGC.SetSubject(ctx, room, "стендап"); err != nil {
		t.Fatalf("SetSubject: %v", err)
	}
	waitSubject(t, bGC, room, "стендап")

	// beta выходит — alpha видит, что beta пропал из участников.
	if err := bGC.LeaveRoom(ctx, room); err != nil {
		t.Fatalf("beta LeaveRoom: %v", err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for hasNick(aGC.Occupants(room), "beta", false) {
		if time.Now().After(deadline) {
			t.Fatalf("beta не исчез из участников alpha после выхода: %+v", aGC.Occupants(room))
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func hasNick(occ []chat.Occupant, nick string, self bool) bool {
	for _, o := range occ {
		if o.Nick == nick && o.Self == self {
			return true
		}
	}
	return false
}

func waitSubject(t *testing.T, gc chat.GroupChat, room, want string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if got := gc.Subject(room); got == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("тема не обновилась до %q (текущая %q)", want, gc.Subject(room))
		}
		time.Sleep(200 * time.Millisecond)
	}
}
