// Package otr добавляет E2E-шифрование OTRv3 (github.com/coyim/otr3) поверх любого
// chat.Transport как прозрачный декоратор. Движок чата работает с ним через интерфейс
// chat.Transport, а управление сессией (старт/стоп/состояние) — через chat.Securable.
//
// Модель: на каждого собеседника — отдельная otr3.Conversation. Политика requireEncryption:
// открытый текст по сети не отправляется НИКОГДА — первое сообщение инициирует AKE, но само
// тело не ставится в скрытую очередь: после установления сессии отправку нужно повторить.
// Долговременный ключ учётки (DSA) генерируется
// один раз и хранится в chat.Store под тем же DEK (попадает под duress crypto-erase).
package otr

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"sync"

	"github.com/coyim/otr3"

	"foxhole/internal/chat"
)

// KeyStore — доступ к сериализованному долговременному OTR-ключу учётки.
type KeyStore interface {
	OTRKey(accID string) ([]byte, bool)
	SetOTRKey(accID string, raw []byte) error
}

// Factory оборачивает inner-фабрику транспорта слоем OTR. Ключ учётки берётся из keys
// (генерируется и сохраняется при первом использовании).
func Factory(inner chat.TransportFactory, keys KeyStore) chat.TransportFactory {
	return func(acc chat.Account) (chat.Transport, error) {
		innerTr, err := inner(acc)
		if err != nil {
			return nil, err
		}
		key, err := loadOrGenKey(keys, acc.ID)
		if err != nil {
			_ = innerTr.Close()
			return nil, err
		}
		return newLayer(innerTr, key), nil
	}
}

// loadOrGenKey возвращает долговременный ключ учётки, генерируя и persisting его при отсутствии
// (или при повреждении сохранённого).
func loadOrGenKey(ks KeyStore, accID string) (*otr3.DSAPrivateKey, error) {
	if raw, ok := ks.OTRKey(accID); ok {
		key := &otr3.DSAPrivateKey{}
		if _, ok := key.Parse(raw); ok {
			return key, nil
		}
	}
	key := &otr3.DSAPrivateKey{}
	if err := key.Generate(rand.Reader); err != nil {
		return nil, err
	}
	if err := ks.SetOTRKey(accID, key.Serialize()); err != nil {
		return nil, err
	}
	return key, nil
}

// Layer — транспорт-декоратor, шифрующий/расшифровывающий тела сообщений по OTRv3.
// Реализует chat.Transport и chat.Securable.
type Layer struct {
	inner chat.Transport
	key   *otr3.DSAPrivateKey

	ctx  context.Context // внутренний lifetime-контекст (для отправок из readLoop/backpressure)
	stop context.CancelFunc
	out  chan chat.IncomingMessage

	mu    sync.Mutex
	convs map[string]*peerConv
}

// peerConv — OTR-сессия с одним собеседником под собственным мьютексом (otr3.Conversation
// не потокобезопасна; per-peer мьютекс также сериализует порядок стэнз AKE).
//
// Поля smp* обновляются обработчиком SMP-событий, который otr3 вызывает синхронно изнутри
// Receive/StartAuthenticate/ProvideAuthenticationSecret — а эти вызовы всегда происходят под
// pc.mu, поэтому отдельной блокировки в обработчике не нужно.
type peerConv struct {
	mu          sync.Mutex
	c           *otr3.Conversation
	smpStatus   chat.SMPStatus
	smpQuestion string
}

// smpHandler переносит SMP-события otr3 в состояние peerConv (для отображения в UI).
type smpHandler struct{ pc *peerConv }

func (h smpHandler) HandleSMPEvent(e otr3.SMPEvent, _ int, question string) {
	switch e {
	case otr3.SMPEventAskForAnswer:
		h.pc.smpStatus = chat.SMPAwaitingSecret
		h.pc.smpQuestion = question
	case otr3.SMPEventAskForSecret:
		h.pc.smpStatus = chat.SMPAwaitingSecret
		h.pc.smpQuestion = ""
	case otr3.SMPEventInProgress:
		h.pc.smpStatus = chat.SMPInProgress
		h.pc.smpQuestion = ""
	case otr3.SMPEventSuccess:
		h.pc.smpStatus = chat.SMPSuccess
		h.pc.smpQuestion = ""
	case otr3.SMPEventFailure, otr3.SMPEventCheated, otr3.SMPEventError:
		h.pc.smpStatus = chat.SMPFailure
		h.pc.smpQuestion = ""
	case otr3.SMPEventAbort:
		// Прилетает инициатору, когда другая сторона прерывает SMP — в т.ч. при несовпадении
		// секрета (отвечающий шлёт abort вместо финального сообщения). Для нас это значит
		// «не подтверждено» → fail closed. Локальную отмену обрабатывает AbortSMP отдельно.
		h.pc.smpStatus = chat.SMPFailure
		h.pc.smpQuestion = ""
	}
}

var (
	_ chat.Transport    = (*Layer)(nil)
	_ chat.Securable    = (*Layer)(nil)
	_ chat.Roster       = (*Layer)(nil)
	_ chat.GroupChat    = (*Layer)(nil)
	_ chat.SelfNotifier = (*Layer)(nil)
)

func newLayer(inner chat.Transport, key *otr3.DSAPrivateKey) *Layer {
	return &Layer{inner: inner, key: key, convs: map[string]*peerConv{}}
}

// conv возвращает (создавая при необходимости) OTR-сессию с собеседником.
func (l *Layer) conv(peer string) *peerConv {
	l.mu.Lock()
	defer l.mu.Unlock()
	if pc := l.convs[peer]; pc != nil {
		return pc
	}
	c := &otr3.Conversation{Rand: rand.Reader}
	c.SetOurKeys([]otr3.PrivateKey{l.key})
	c.Policies.AllowV3()
	c.Policies.RequireEncryption() // открытый текст по сети не отправляется
	c.Policies.WhitespaceStartAKE()
	c.Policies.ErrorStartAKE()
	pc := &peerConv{c: c}
	c.SetSMPEventHandler(smpHandler{pc})
	l.convs[peer] = pc
	return pc
}

// Connect подключает inner-транспорт и запускает чтение/расшифровку входящих.
func (l *Layer) Connect(ctx context.Context) (<-chan chat.IncomingMessage, error) {
	inCh, err := l.inner.Connect(ctx)
	if err != nil {
		return nil, err
	}
	runCtx, stop := context.WithCancel(context.Background())
	l.ctx = runCtx
	l.stop = stop
	l.out = make(chan chat.IncomingMessage, 32)
	go l.readLoop(inCh)
	return l.out, nil
}

func (l *Layer) readLoop(inCh <-chan chat.IncomingMessage) {
	defer close(l.out)
	for msg := range inCh {
		if err := l.handleIncoming(msg); err != nil {
			_ = l.inner.Close()
			return
		}
	}
}

// handleIncoming пропускает входящую стэнзу через OTR: служебные сообщения AKE порождают
// ответы (отправляются обратно), сообщения-данные расшифровываются и уходят наверх.
func (l *Layer) handleIncoming(msg chat.IncomingMessage) error {
	// Групповые (MUC) сообщения не проходят через OTR (OTR — это 1:1; E2E для групп — OMEMO,
	// отложено). Пропускаем напрямую наверх.
	if msg.Room {
		return l.deliver(msg)
	}
	pc := l.conv(msg.Peer)
	pc.mu.Lock()
	plain, toSend, receiveErr := pc.c.Receive(otr3.ValidMessage(msg.Body))
	if receiveErr != nil {
		pc.mu.Unlock()
		return receiveErr
	}
	// Ответы AKE/heartbeat шлём под тем же мьютексом — сохраняем порядок стэнз для пира.
	for _, w := range toSend {
		if err := l.inner.Send(l.sendCtx(), msg.Peer, string(w)); err != nil {
			pc.mu.Unlock()
			return err
		}
	}
	pc.mu.Unlock()
	// Наверх отдаём вне мьютекса, чтобы backpressure потребителя не блокировал OTR-сессию.
	// Копируем исходную стэнзу и заменяем только тело — так не теряем прочие поля при их
	// добавлении (для 1:1 Room/Nick/Out нулевые).
	if len(plain) > 0 {
		up := msg
		up.Body = string(plain)
		return l.deliver(up)
	}
	return nil
}

func (l *Layer) deliver(msg chat.IncomingMessage) error {
	select {
	case l.out <- msg:
		return nil
	case <-l.ctx.Done():
		return l.ctx.Err()
	}
}

// Send шифрует тело и отправляет результат(ы) через inner-транспорт. До установления сессии
// отправляет только OTR query и возвращает ErrSecureSessionPending: тело не считается
// отправленным и не может потеряться из-за отложенной ошибки AKE.
func (l *Layer) Send(ctx context.Context, peer, body string) error {
	pc := l.conv(peer)
	pc.mu.Lock()
	defer pc.mu.Unlock()
	if !pc.c.IsEncrypted() {
		if err := l.inner.Send(ctx, peer, string(pc.c.QueryMessage())); err != nil {
			return err
		}
		return chat.ErrSecureSessionPending
	}
	wires, err := pc.c.Send(otr3.ValidMessage(body))
	if err != nil {
		return err
	}
	for _, w := range wires {
		if err := l.inner.Send(ctx, peer, string(w)); err != nil {
			return err
		}
	}
	return nil
}

// StartSecure инициирует AKE (отправляет OTR query собеседнику).
func (l *Layer) StartSecure(ctx context.Context, peer string) error {
	pc := l.conv(peer)
	pc.mu.Lock()
	defer pc.mu.Unlock()
	return l.inner.Send(ctx, peer, string(pc.c.QueryMessage()))
}

// EndSecure завершает OTR-сессию (шлёт собеседнику сообщение о завершении).
func (l *Layer) EndSecure(ctx context.Context, peer string) error {
	pc := l.conv(peer)
	pc.mu.Lock()
	defer pc.mu.Unlock()
	toSend, err := pc.c.End()
	if err != nil {
		return err
	}
	for _, w := range toSend {
		if err := l.inner.Send(ctx, peer, string(w)); err != nil {
			return err
		}
	}
	return nil
}

// SecurityState возвращает текущее состояние шифрования с собеседником.
func (l *Layer) SecurityState(peer string) chat.SecurityState {
	pc := l.conv(peer)
	pc.mu.Lock()
	defer pc.mu.Unlock()
	st := chat.SecurityState{
		Supported:      true,
		OurFingerprint: fingerprint(l.key.PublicKey()),
		SMP:            pc.smpStatus,
		SMPQuestion:    pc.smpQuestion,
	}
	if pc.c.IsEncrypted() {
		st.Active = true
		if tk := pc.c.GetTheirKey(); tk != nil {
			st.TheirFingerprint = fingerprint(tk)
		}
	}
	return st
}

// StartSMP инициирует SMP-верификацию: общий секрет и необязательный вопрос.
func (l *Layer) StartSMP(ctx context.Context, peer, question, secret string) error {
	pc := l.conv(peer)
	pc.mu.Lock()
	defer pc.mu.Unlock()
	msgs, err := pc.c.StartAuthenticate(question, []byte(secret))
	if err != nil {
		return err
	}
	return l.sendAll(ctx, peer, msgs)
}

// ProvideSMPSecret отвечает на входящий SMP-запрос общим секретом.
func (l *Layer) ProvideSMPSecret(ctx context.Context, peer, secret string) error {
	pc := l.conv(peer)
	pc.mu.Lock()
	defer pc.mu.Unlock()
	msgs, err := pc.c.ProvideAuthenticationSecret([]byte(secret))
	if err != nil {
		return err
	}
	return l.sendAll(ctx, peer, msgs)
}

// AbortSMP прерывает текущую SMP-верификацию.
func (l *Layer) AbortSMP(ctx context.Context, peer string) error {
	pc := l.conv(peer)
	pc.mu.Lock()
	defer pc.mu.Unlock()
	msgs, err := pc.c.AbortAuthentication()
	if err != nil {
		return err
	}
	// Локальная отмена пользователем — не «провал»: вернуть в исходное состояние. Другая
	// сторона получит abort-сообщение и увидит у себя неуспех.
	pc.smpStatus = chat.SMPNone
	pc.smpQuestion = ""
	return l.sendAll(ctx, peer, msgs)
}

// sendAll отправляет набор OTR-сообщений (SMP-стэнзы) через inner-транспорт.
func (l *Layer) sendAll(ctx context.Context, peer string, msgs []otr3.ValidMessage) error {
	for _, m := range msgs {
		if err := l.inner.Send(ctx, peer, string(m)); err != nil {
			return err
		}
	}
	return nil
}

// NotifySelf — служебное уведомление на собственную учётку (напоминание себе). Намеренно В ОБХОД
// OTR: с самим собой защищённую сессию не установить, а тело по контракту chat.SelfNotifier
// нечувствительно. Делегируем внутреннему транспорту, если он это умеет.
func (l *Layer) NotifySelf(ctx context.Context, body string) error {
	n, ok := l.inner.(chat.SelfNotifier)
	if !ok {
		return chat.ErrSelfNotifyUnsupported
	}
	return n.NotifySelf(ctx, body)
}

// --- chat.Roster: roster/контакты не шифруются OTR (это IQ/presence), просто делегируем
// внутреннему транспорту, если он умеет roster. ---

func (l *Layer) Contacts() []chat.Contact {
	if r, ok := l.inner.(chat.Roster); ok {
		return r.Contacts()
	}
	return nil
}

func (l *Layer) PendingRequests() []string {
	if r, ok := l.inner.(chat.Roster); ok {
		return r.PendingRequests()
	}
	return nil
}

func (l *Layer) AddContact(ctx context.Context, jid, name string) error {
	return l.rosterOp(func(r chat.Roster) error { return r.AddContact(ctx, jid, name) })
}

func (l *Layer) RemoveContact(ctx context.Context, jid string) error {
	return l.rosterOp(func(r chat.Roster) error { return r.RemoveContact(ctx, jid) })
}

func (l *Layer) Approve(ctx context.Context, jid string) error {
	return l.rosterOp(func(r chat.Roster) error { return r.Approve(ctx, jid) })
}

func (l *Layer) Deny(ctx context.Context, jid string) error {
	return l.rosterOp(func(r chat.Roster) error { return r.Deny(ctx, jid) })
}

func (l *Layer) rosterOp(fn func(chat.Roster) error) error {
	if r, ok := l.inner.(chat.Roster); ok {
		return fn(r)
	}
	return chat.ErrRosterUnsupported
}

// --- chat.GroupChat: групповые чаты (MUC) не шифруются OTR (E2E для групп — OMEMO, отложено),
// просто делегируем внутреннему транспорту, если он умеет MUC. ---

func (l *Layer) JoinRoom(ctx context.Context, roomJID, nick string) error {
	return l.groupOp(func(g chat.GroupChat) error { return g.JoinRoom(ctx, roomJID, nick) })
}

func (l *Layer) LeaveRoom(ctx context.Context, roomJID string) error {
	return l.groupOp(func(g chat.GroupChat) error { return g.LeaveRoom(ctx, roomJID) })
}

func (l *Layer) SendRoom(ctx context.Context, roomJID, body string) error {
	return l.groupOp(func(g chat.GroupChat) error { return g.SendRoom(ctx, roomJID, body) })
}

func (l *Layer) SetSubject(ctx context.Context, roomJID, subject string) error {
	return l.groupOp(func(g chat.GroupChat) error { return g.SetSubject(ctx, roomJID, subject) })
}

func (l *Layer) Occupants(roomJID string) []chat.Occupant {
	if g, ok := l.inner.(chat.GroupChat); ok {
		return g.Occupants(roomJID)
	}
	return nil
}

func (l *Layer) Subject(roomJID string) string {
	if g, ok := l.inner.(chat.GroupChat); ok {
		return g.Subject(roomJID)
	}
	return ""
}

func (l *Layer) groupOp(fn func(chat.GroupChat) error) error {
	if g, ok := l.inner.(chat.GroupChat); ok {
		return fn(g)
	}
	return chat.ErrGroupChatUnsupported
}

// Close закрывает inner-транспорт (readLoop завершится по закрытию его канала).
func (l *Layer) Close() error {
	if l.stop != nil {
		l.stop()
	}
	return l.inner.Close()
}

func (l *Layer) sendCtx() context.Context {
	if l.ctx != nil {
		return l.ctx
	}
	return context.Background()
}

func fingerprint(pub otr3.PublicKey) string {
	if pub == nil {
		return ""
	}
	return hex.EncodeToString(pub.Fingerprint())
}
