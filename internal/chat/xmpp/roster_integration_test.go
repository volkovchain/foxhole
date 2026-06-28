//go:build integration

// Живая проверка roster/presence против НАСТОЯЩЕГО XMPP-сервера: добавление контакта,
// входящий запрос подписки, взаимное одобрение, появление онлайн-присутствия, удаление.
// Использует отдельную пару аккаунтов (rosa/rosb из testserver.sh), чтобы не пересекаться
// с тестами обмена сообщениями.
package xmpp

import (
	"context"
	"testing"
	"time"

	"foxhole/internal/chat"
)

func waitFor(t *testing.T, d time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("условие не выполнилось за %s: %s", d, desc)
}

func contains(ss []string, s string) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}

func contactOnline(cs []chat.Contact, jid string) bool {
	for _, c := range cs {
		if c.JID == jid {
			return c.Online
		}
	}
	return false
}

func contactPresent(cs []chat.Contact, jid string) bool {
	for _, c := range cs {
		if c.JID == jid {
			return true
		}
	}
	return false
}

func TestLiveRoster(t *testing.T) {
	e := loadEnv(t)
	ua := getenvDefault("FOXHOLE_XMPP_ROS_USER_A", "rosa")
	pa := getenvDefault("FOXHOLE_XMPP_ROS_PASS_A", "s3cret-rosa")
	ub := getenvDefault("FOXHOLE_XMPP_ROS_USER_B", "rosb")
	pb := getenvDefault("FOXHOLE_XMPP_ROS_PASS_B", "s3cret-rosb")
	aJID := e.jid(ua)
	bJID := e.jid(ub)

	aTr, _ := e.dial(t, ua, pa)
	defer aTr.Close()
	bTr, _ := e.dial(t, ub, pb)
	defer bTr.Close()

	aR := aTr.(chat.Roster)
	bR := bTr.(chat.Roster)
	ctx := context.Background()

	time.Sleep(500 * time.Millisecond) // дать presence обоих и начальный fetch roster осесть

	// Чистый старт: убрать возможные остатки от предыдущих прогонов на том же контейнере.
	_ = aR.RemoveContact(ctx, bJID)
	_ = bR.RemoveContact(ctx, aJID)
	time.Sleep(300 * time.Millisecond)

	// 1. A добавляет B → B получает запрос подписки.
	if err := aR.AddContact(ctx, bJID, "Bob"); err != nil {
		t.Fatalf("AddContact: %v", err)
	}
	waitFor(t, 10*time.Second, "B получает запрос подписки от A", func() bool {
		return contains(bR.PendingRequests(), aJID)
	})

	// 2. B одобряет → даёт A видеть себя и запрашивает взаимную подписку.
	if err := bR.Approve(ctx, aJID); err != nil {
		t.Fatalf("Approve(B): %v", err)
	}

	// 3. A получает встречный запрос от B и одобряет → подписка становится взаимной.
	waitFor(t, 10*time.Second, "A получает встречный запрос от B", func() bool {
		return contains(aR.PendingRequests(), bJID)
	})
	if err := aR.Approve(ctx, bJID); err != nil {
		t.Fatalf("Approve(A): %v", err)
	}

	// 4. Оба видят друг друга онлайн.
	waitFor(t, 15*time.Second, "A видит B онлайн", func() bool {
		return contactOnline(aR.Contacts(), bJID)
	})
	waitFor(t, 15*time.Second, "B видит A онлайн", func() bool {
		return contactOnline(bR.Contacts(), aJID)
	})

	// 5. A удаляет B → у A контакт исчезает.
	if err := aR.RemoveContact(ctx, bJID); err != nil {
		t.Fatalf("RemoveContact: %v", err)
	}
	if contactPresent(aR.Contacts(), bJID) {
		t.Errorf("после RemoveContact B всё ещё в контактах A: %+v", aR.Contacts())
	}
}
