package chat

import (
	"context"
	"errors"
	"strings"
	"time"
)

// ErrGroupChatUnsupported — активный транспорт не поддерживает групповые чаты (loopback).
var ErrGroupChatUnsupported = errors.New("chat: транспорт не поддерживает групповые чаты (MUC)")

// Occupant — участник комнаты MUC (по присутствию). Эфемерен (как presence контактов).
type Occupant struct {
	Nick        string
	Role        string // moderator / participant / visitor
	Affiliation string // owner / admin / member / none
	Self        bool   // это мы
}

// GroupChat реализуется транспортом, умеющим групповые чаты (XMPP MUC, XEP-0045). Движок
// проксирует к активному транспорту. Групповые сообщения НЕ шифруются OTR (E2E для групп —
// это OMEMO, отложено; см. docs/05 M4): идут плейнтекстом, как и сам протокол MUC.
type GroupChat interface {
	// JoinRoom заходит в комнату roomJID под ником nick. Идемпотентно для уже занятой комнаты.
	// Блокируется до подтверждения захода (self-presence) либо ошибки/таймаута ctx.
	JoinRoom(ctx context.Context, roomJID, nick string) error
	// LeaveRoom выходит из комнаты.
	LeaveRoom(ctx context.Context, roomJID string) error
	// SendRoom отправляет групповое сообщение в комнату (тип groupchat). Сообщение НЕ пишется
	// в историю локально — оно вернётся отражением от сервера и будет сохранено через канал
	// входящих (так сохраняется корректный порядок и исключаются дубли).
	SendRoom(ctx context.Context, roomJID, body string) error
	// SetSubject задаёт тему комнаты.
	SetSubject(ctx context.Context, roomJID, subject string) error
	// Occupants возвращает текущих участников комнаты (по presence). Пусто, если не в комнате.
	Occupants(roomJID string) []Occupant
	// Subject возвращает последнюю известную тему комнаты.
	Subject(roomJID string) string
}

// JoinRoom заходит в комнату на активной учётке и персистит её (для авто-перезахода и показа в
// UI). Если подключено и транспорт умеет MUC — сначала живой заход (валидация ника), затем
// персист. Если не подключено — комната сохраняется оптимистично и зайдётся при подключении.
func (e *Engine) JoinRoom(accID, roomJID, nick string) error {
	nick = strings.TrimSpace(nick)
	if nick == "" {
		if acc, ok := e.store.FindAccount(accID); ok {
			nick = localpart(acc.JID)
		}
	}
	if nick == "" {
		return errors.New("chat: не задан ник для комнаты")
	}
	if gc, done, ok := e.activeGroupChat(accID); ok {
		defer done()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if err := gc.JoinRoom(ctx, roomJID, nick); err != nil {
			return err
		}
	}
	_, err := e.store.AddRoom(accID, roomJID, nick)
	return err
}

// LeaveRoom выходит из комнаты (живой выход — best-effort) и убирает её из persisted-списка.
func (e *Engine) LeaveRoom(accID, roomJID string) error {
	var leaveErr error
	if gc, done, ok := e.activeGroupChat(accID); ok {
		defer done()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		leaveErr = gc.LeaveRoom(ctx, roomJID)
	}
	return errors.Join(leaveErr, e.store.RemoveRoom(accID, roomJID))
}

// SendRoom отправляет групповое сообщение в комнату. В историю не пишет (сохранит отражение).
func (e *Engine) SendRoom(accID, roomJID, body string) error {
	return e.groupOp(accID, func(ctx context.Context, gc GroupChat) error {
		return gc.SendRoom(ctx, roomJID, body)
	})
}

// SetRoomSubject задаёт тему комнаты на активной учётке.
func (e *Engine) SetRoomSubject(accID, roomJID, subject string) error {
	return e.groupOp(accID, func(ctx context.Context, gc GroupChat) error {
		return gc.SetSubject(ctx, roomJID, subject)
	})
}

// RoomOccupants возвращает участников комнаты (пусто, если не подключено / без MUC).
func (e *Engine) RoomOccupants(accID, roomJID string) []Occupant {
	if gc, done, ok := e.activeGroupChat(accID); ok {
		defer done()
		return gc.Occupants(roomJID)
	}
	return nil
}

// RoomSubject возвращает тему комнаты (пусто, если не подключено / без MUC).
func (e *Engine) RoomSubject(accID, roomJID string) string {
	if gc, done, ok := e.activeGroupChat(accID); ok {
		defer done()
		return gc.Subject(roomJID)
	}
	return ""
}

// Rooms возвращает persisted-комнаты учётки (работает и без подключения).
func (e *Engine) Rooms(accID string) []Room { return e.store.Rooms(accID) }

// RoomConversations возвращает сводки по комнатам учётки (persisted + история).
func (e *Engine) RoomConversations(accID string) []RoomConversation {
	return e.store.RoomConversations(accID)
}

// groupOp выполняет операцию MUC на активной учётке с таймаутом.
func (e *Engine) groupOp(accID string, fn func(context.Context, GroupChat) error) error {
	gc, done, ok := e.activeGroupChat(accID)
	if !ok {
		e.mu.Lock()
		connected := e.state == Connected && e.accID == accID
		e.mu.Unlock()
		if !connected {
			return errNotConnected
		}
		return ErrGroupChatUnsupported
	}
	defer done()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return fn(ctx, gc)
}

// activeGroupChat возвращает активный транспорт как GroupChat, если учётка подключена и транспорт
// поддерживает MUC.
func (e *Engine) activeGroupChat(accID string) (GroupChat, func(), bool) {
	e.mu.Lock()
	if e.state != Connected || e.accID != accID || e.tr == nil {
		e.mu.Unlock()
		return nil, nil, false
	}
	gc, ok := e.tr.(GroupChat)
	if !ok {
		e.mu.Unlock()
		return nil, nil, false
	}
	e.wg.Add(1)
	e.mu.Unlock()
	return gc, e.wg.Done, true
}

// localpart возвращает часть JID до '@' (для ника по умолчанию).
func localpart(jid string) string {
	if local, _, ok := strings.Cut(jid, "@"); ok {
		return local
	}
	return jid
}
