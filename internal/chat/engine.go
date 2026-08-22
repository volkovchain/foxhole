package chat

import (
	"context"
	"errors"
	"sync"
	"time"
)

// IncomingMessage — входящее сообщение от транспорта. Для групповых (MUC) Room=true, Peer —
// bare JID комнаты, Nick — ник отправителя, Out — отражено ли сообщение нами самими.
type IncomingMessage struct {
	Peer string
	Body string
	Time time.Time
	Room bool   // групповое сообщение (MUC)
	Nick string // ник отправителя в комнате (только для Room)
	Out  bool   // true = это наше же сообщение, отражённое сервером комнаты (только для Room)
}

// Transport — абстракция над XMPP-соединением одной учётки. Реализации: loopback (тесты/демо)
// и реальный XMPP-over-Tor (internal/chat/xmpp). Движок не знает деталей протокола.
type Transport interface {
	// Connect устанавливает соединение и возвращает канал входящих сообщений. Канал
	// закрывается при разрыве соединения. ctx ограничивает только handshake; после успешного
	// возврата lifetime соединения управляется Close.
	Connect(ctx context.Context) (<-chan IncomingMessage, error)
	// Send отправляет сообщение собеседнику (bare JID).
	Send(ctx context.Context, peer, body string) error
	// Close завершает соединение.
	Close() error
}

// TransportFactory создаёт транспорт для учётки.
type TransportFactory func(Account) (Transport, error)

// ConnState — состояние соединения.
type ConnState int

const (
	Disconnected ConnState = iota
	Connecting
	Connected
)

func (c ConnState) String() string {
	switch c {
	case Connecting:
		return "подключение"
	case Connected:
		return "подключено"
	default:
		return "отключено"
	}
}

var errNotConnected = errors.New("chat: учётка не подключена")

// Engine управляет одним активным соединением и сохраняет переписку в Store.
//
// Disconnect — барьер: дожидается завершения читающей горутины И всех незавершённых
// отправок. Это критично для безопасной остановки сессии: владелец Store (web.Server)
// затирает DEK только после Disconnect, поэтому ни одна горутина не обратится к
// затёртому DEK (use-after-free).
type Engine struct {
	store   *Store
	factory TransportFactory

	opMu    sync.Mutex // сериализует публикацию/teardown транспортов и WaitGroup barrier
	mu      sync.Mutex
	wg      sync.WaitGroup // readLoop + незавершённые Send
	accID   string
	tr      Transport
	state   ConnState
	cancel  context.CancelFunc
	lastErr error
	stopSeq uint64 // увеличивается каждым Disconnect; Connect не публикуется через такой запрос
}

// NewEngine создаёт движок поверх хранилища и фабрики транспорта.
func NewEngine(store *Store, factory TransportFactory) *Engine {
	return &Engine{store: store, factory: factory, state: Disconnected}
}

// Connect подключает учётку по ID. Повторный вызов для уже подключённой — no-op.
// Иное активное соединение предварительно закрывается (с ожиданием).
func (e *Engine) Connect(accID string) error {
	e.opMu.Lock()
	defer e.opMu.Unlock()

	e.mu.Lock()
	if e.state == Connected && e.accID == accID {
		e.mu.Unlock()
		return nil
	}
	startStopSeq := e.stopSeq
	e.mu.Unlock()

	e.disconnectUnderOp() // барьерный teardown существующего соединения

	acc, ok := e.store.FindAccount(accID)
	if !ok {
		return ErrNotFound
	}
	tr, err := e.factory(acc)
	if err != nil {
		e.setErr(err)
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	e.mu.Lock()
	if e.stopSeq != startStopSeq {
		e.mu.Unlock()
		cancel()
		_ = tr.Close()
		return context.Canceled
	}
	e.accID = acc.ID
	e.cancel = cancel // Disconnect может отменить даже ещё незавершённый Transport.Connect
	e.state = Connecting
	e.lastErr = nil
	e.mu.Unlock()

	ch, err := tr.Connect(ctx)
	if err != nil {
		cancel()
		_ = tr.Close()
		e.mu.Lock()
		if e.stopSeq == startStopSeq && e.state == Connecting && e.accID == acc.ID {
			e.accID = ""
			e.cancel = nil
			e.state = Disconnected
			e.lastErr = err
		}
		e.mu.Unlock()
		return err
	}

	e.mu.Lock()
	if e.stopSeq != startStopSeq || e.state != Connecting || e.accID != acc.ID {
		e.mu.Unlock()
		cancel()
		_ = tr.Close()
		return context.Canceled
	}
	e.tr = tr
	e.state = Connected
	e.lastErr = nil
	e.wg.Add(1)
	// Авто-перезаход в persisted-комнаты, если транспорт поддерживает MUC. Под wg — чтобы
	// Disconnect дождался горутины до затирания DEK (она читает store).
	if gc, ok := tr.(GroupChat); ok {
		e.wg.Add(1)
		go e.rejoinRooms(ctx, acc.ID, gc)
	}
	e.mu.Unlock()

	go e.readLoop(acc.ID, ch)
	return nil
}

// rejoinRooms перезаходит во все persisted-комнаты учётки на свежем соединении. Ошибки отдельных
// комнат не фатальны (например, занятый ник) — пропускаем, остальные обрабатываем.
//
// Комнаты независимы — заходим параллельно: через Tor каждый заход — это сетевой раунд-трип в
// секунды, серийно это N×задержка. Локальный WaitGroup гарантирует, что rejoinRooms (а значит и
// e.wg) завершится только после всех заходов — барьер DEK при Disconnect сохраняется.
func (e *Engine) rejoinRooms(ctx context.Context, accID string, gc GroupChat) {
	defer e.wg.Done()
	var wg sync.WaitGroup
	for _, rm := range e.store.Rooms(accID) {
		if ctx.Err() != nil {
			break
		}
		wg.Go(func() {
			_ = gc.JoinRoom(ctx, rm.JID, rm.Nick)
		})
	}
	wg.Wait()
}

func (e *Engine) readLoop(accID string, ch <-chan IncomingMessage) {
	defer e.wg.Done()
	for msg := range ch {
		var err error
		if msg.Room {
			_, err = e.store.AppendRoomMessage(accID, msg.Peer, msg.Nick, msg.Body, msg.Out, msg.Time)
		} else {
			_, err = e.store.AppendIncoming(accID, msg.Peer, msg.Body, msg.Time)
		}
		if err != nil {
			var tr Transport
			e.mu.Lock()
			if e.accID == accID {
				e.lastErr = err
				e.state = Disconnected
				tr = e.tr
				if e.cancel != nil {
					e.cancel()
				}
			}
			e.mu.Unlock()
			if tr != nil {
				_ = tr.Close()
			}
			return
		}
	}
	e.mu.Lock()
	if e.accID == accID {
		e.state = Disconnected
	}
	e.mu.Unlock()
}

// Send отправляет сообщение и при успехе сохраняет его как исходящее.
func (e *Engine) Send(accID, peer, body string) error {
	e.mu.Lock()
	if e.state != Connected || e.accID != accID {
		e.mu.Unlock()
		return errNotConnected
	}
	tr := e.tr
	e.wg.Add(1) // под e.mu — синхронно с проверкой state (барьер Disconnect это учтёт)
	e.mu.Unlock()
	defer e.wg.Done()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	// Метку времени фиксируем ДО отправки: исходящее логически предшествует любому ответу.
	sentAt := time.Now()
	if err := tr.Send(ctx, peer, body); err != nil {
		return err
	}
	_, err := e.store.AppendOutgoing(accID, peer, body, sentAt)
	return err
}

// Disconnect закрывает активное соединение и дожидается завершения всех горутин/отправок.
func (e *Engine) Disconnect() {
	// Отмена выполняется до opMu: если Transport.Connect ещё блокируется, он должен получить
	// cancel, чтобы Disconnect не ждал сетевой timeout целиком.
	e.mu.Lock()
	e.stopSeq++
	if e.cancel != nil {
		e.cancel()
	}
	e.state = Disconnected
	e.accID = ""
	e.mu.Unlock()

	e.opMu.Lock()
	defer e.opMu.Unlock()
	e.disconnectUnderOp()
}

func (e *Engine) disconnectUnderOp() {
	e.mu.Lock()
	tr := e.tr
	cancel := e.cancel
	e.tr = nil
	e.cancel = nil
	e.state = Disconnected
	e.accID = ""
	e.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if tr != nil {
		if err := tr.Close(); err != nil {
			e.setErr(err)
		}
	}
	e.wg.Wait()
}

// Status возвращает ID активной учётки, состояние и последнюю ошибку.
func (e *Engine) Status() (accID string, state ConnState, lastErr error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.accID, e.state, e.lastErr
}

func (e *Engine) setErr(err error) {
	e.mu.Lock()
	e.lastErr = err
	e.mu.Unlock()
}
