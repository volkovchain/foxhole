package chat

import (
	"context"
	"errors"
	"time"
)

// ErrSelfNotifyUnsupported — активный транспорт не умеет отправлять уведомление себе (например
// loopback, который не знает собственного JID).
var ErrSelfNotifyUnsupported = errors.New("chat: транспорт не поддерживает уведомления себе")

// SelfNotifier реализуется транспортом, способным отправить служебное сообщение на собственную
// учётку (свой bare JID). Это ОТДЕЛЬНЫЙ от Send путь: уведомление себе НЕ шифруется OTR (OTR с
// самим собой невозможен — нет второй стороны для AKE) и предназначено только для
// нечувствительных служебных сообщений, в первую очередь напоминаний о ротации. Тело обязано
// быть минимальным и не содержать секретов: при включённом сетевом пути его в открытом виде
// увидит XMPP-сервер.
type SelfNotifier interface {
	NotifySelf(ctx context.Context, body string) error
}

// NotifySelf отправляет служебное сообщение на собственную учётку accID через активный
// транспорт, если тот это поддерживает. В историю не пишет — локальную запись напоминания
// делает вызывающий (web.Server). Участвует в барьере Disconnect наравне с Send, поэтому
// безопасен относительно затирания DEK при остановке сессии.
func (e *Engine) NotifySelf(accID, body string) error {
	e.mu.Lock()
	if e.state != Connected || e.accID != accID || e.tr == nil {
		e.mu.Unlock()
		return errNotConnected
	}
	tr := e.tr
	e.wg.Add(1) // под e.mu — синхронно с проверкой state (барьер Disconnect это учтёт)
	e.mu.Unlock()
	defer e.wg.Done()

	n, ok := tr.(SelfNotifier)
	if !ok {
		return ErrSelfNotifyUnsupported
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	err := n.NotifySelf(ctx, body)
	if err != nil {
		e.setErr(err)
	}
	return err
}
