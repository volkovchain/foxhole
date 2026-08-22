package chat

import (
	"context"
	"errors"
	"time"
)

// ErrRosterUnsupported — активный транспорт не поддерживает roster/контакты (loopback).
var ErrRosterUnsupported = errors.New("chat: транспорт не поддерживает контакты (roster)")

// Contact — запись roster с текущим присутствием (для отображения списка контактов).
type Contact struct {
	JID          string
	Name         string
	Subscription string // none / to / from / both
	Online       bool
	Status       string // текст <status> из presence, если есть
}

// Roster реализуется транспортом, умеющим работать с контактами и presence-подписками
// (XMPP roster). Движок проксирует к активному транспорту.
type Roster interface {
	// Contacts возвращает снимок roster с текущим присутствием.
	Contacts() []Contact
	// PendingRequests возвращает JID'ы, запросившие у нас подписку на presence (ожидают решения).
	PendingRequests() []string
	// AddContact добавляет контакт в roster и запрашивает подписку на его presence.
	AddContact(ctx context.Context, jid, name string) error
	// RemoveContact удаляет контакт из roster (и отзывает подписки).
	RemoveContact(ctx context.Context, jid string) error
	// Approve одобряет входящий запрос подписки и запрашивает взаимную подписку.
	Approve(ctx context.Context, jid string) error
	// Deny отклоняет (или отзывает) входящий запрос подписки.
	Deny(ctx context.Context, jid string) error
}

// Contacts возвращает контакты активной учётки (пусто, если не подключено / без roster).
func (e *Engine) Contacts(accID string) []Contact {
	if r, done, ok := e.activeRoster(accID); ok {
		defer done()
		return r.Contacts()
	}
	return nil
}

// PendingRequests возвращает входящие запросы подписки активной учётки.
func (e *Engine) PendingRequests(accID string) []string {
	if r, done, ok := e.activeRoster(accID); ok {
		defer done()
		return r.PendingRequests()
	}
	return nil
}

// AddContact добавляет контакт на активной учётке.
func (e *Engine) AddContact(accID, jid, name string) error {
	return e.rosterOp(accID, func(ctx context.Context, r Roster) error {
		return r.AddContact(ctx, jid, name)
	})
}

// RemoveContact удаляет контакт на активной учётке.
func (e *Engine) RemoveContact(accID, jid string) error {
	return e.rosterOp(accID, func(ctx context.Context, r Roster) error {
		return r.RemoveContact(ctx, jid)
	})
}

// ApproveContact одобряет входящий запрос подписки.
func (e *Engine) ApproveContact(accID, jid string) error {
	return e.rosterOp(accID, func(ctx context.Context, r Roster) error {
		return r.Approve(ctx, jid)
	})
}

// DenyContact отклоняет входящий запрос подписки.
func (e *Engine) DenyContact(accID, jid string) error {
	return e.rosterOp(accID, func(ctx context.Context, r Roster) error {
		return r.Deny(ctx, jid)
	})
}

// rosterOp выполняет операцию roster на активной учётке с таймаутом.
func (e *Engine) rosterOp(accID string, fn func(context.Context, Roster) error) error {
	r, done, ok := e.activeRoster(accID)
	if !ok {
		e.mu.Lock()
		connected := e.state == Connected && e.accID == accID
		e.mu.Unlock()
		if !connected {
			return errNotConnected
		}
		return ErrRosterUnsupported
	}
	defer done()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return fn(ctx, r)
}

// activeRoster возвращает активный транспорт как Roster, если учётка подключена и транспорт
// поддерживает roster.
func (e *Engine) activeRoster(accID string) (Roster, func(), bool) {
	e.mu.Lock()
	if e.state != Connected || e.accID != accID || e.tr == nil {
		e.mu.Unlock()
		return nil, nil, false
	}
	r, ok := e.tr.(Roster)
	if !ok {
		e.mu.Unlock()
		return nil, nil, false
	}
	e.wg.Add(1)
	e.mu.Unlock()
	return r, e.wg.Done, true
}
