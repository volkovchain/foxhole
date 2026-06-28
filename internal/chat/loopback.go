package chat

import (
	"context"
	"errors"
	"sync"
	"time"
)

// LoopbackTransport — транспорт без сети: каждое исходящее сообщение возвращается как
// входящее «эхо» от того же собеседника. Используется для тестов и демонстрации UI без
// XMPP-сервера. Не является jabber-клиентом — реальный транспорт в internal/chat/xmpp.
type LoopbackTransport struct {
	mu     sync.Mutex
	ch     chan IncomingMessage
	closed bool
	now    func() time.Time
}

// NewLoopbackTransport — фабрика loopback-транспорта (сигнатура TransportFactory).
func NewLoopbackTransport(_ Account) (Transport, error) {
	return &LoopbackTransport{ch: make(chan IncomingMessage, 32), now: time.Now}, nil
}

func (l *LoopbackTransport) Connect(_ context.Context) (<-chan IncomingMessage, error) {
	return l.ch, nil
}

func (l *LoopbackTransport) Send(_ context.Context, peer, body string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return errors.New("loopback: соединение закрыто")
	}
	select {
	case l.ch <- IncomingMessage{Peer: peer, Body: "↩ " + body, Time: l.now()}:
	default: // буфер полон — молча отбрасываем эхо
	}
	return nil
}

func (l *LoopbackTransport) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.closed {
		l.closed = true
		close(l.ch)
	}
	return nil
}
