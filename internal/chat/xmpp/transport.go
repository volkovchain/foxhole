// Package xmpp — реальный транспорт чата поверх XMPP (mellium.im/xmpp), с маршрутизацией
// через Tor SOCKS5. Реализует chat.Transport.
//
// СТАТУС: протокольная часть ПРОВЕРЕНА против живого сервера (ejabberd 26.4.0): TCP-дозвон,
// STARTTLS (с возможностью закрепить сертификат через Config.TLSConfig), SASL (SCRAM),
// привязка ресурса, начальное присутствие, приём/отправка 1:1 в обе стороны, отказ при
// неверном пароле, реконнект после Close. Воспроизводится:
// internal/chat/xmpp/testserver.sh поднимает сервер, transport_integration_test.go
// (build-tag `integration`) гоняет сценарии.
//
// 2026-10-23 проверен также настоящий Tor SOCKS5 -> onion ejabberd 26.09 с client-auth,
// pinned STARTTLS, OTR/SMP, roster и MUC, включая подключение через HTTP UI foxholed.
// FOXHOLE_XMPP_TOR_SOCKS включает этот путь в integration tests вместо локального dialer.
// По умолчанию демон использует loopback; реальный транспорт включается -transport xmpp.
package xmpp

import (
	"context"
	"crypto/tls"
	"encoding/xml"
	"fmt"
	"net"
	"strconv"
	"sync"
	"time"

	"golang.org/x/net/proxy"
	"mellium.im/sasl"
	"mellium.im/xmlstream"
	mxmpp "mellium.im/xmpp"
	"mellium.im/xmpp/jid"
	"mellium.im/xmpp/mux"
	"mellium.im/xmpp/roster"
	"mellium.im/xmpp/stanza"

	"foxhole/internal/chat"
)

// Config — параметры транспорта.
type Config struct {
	TorSOCKS string // адрес Tor SOCKS5, по умолчанию 127.0.0.1:9050
	// directDialer доступен только integration-тестам этого пакета. Production-код не может
	// выбрать clearnet-путь: XMPP всегда направляется через Tor.
	directDialer proxy.ContextDialer
	// TLSConfig, если задан, используется как основа для STARTTLS. Позволяет закрепить
	// сертификат известного сервера (cert pinning через RootCAs) — полезно для onion/clearnet
	// XMPP-сервера с самоподписанным сертификатом. ServerName при необходимости
	// проставляется автоматически из доменной части JID. Если nil — проверка по системным
	// корням с ServerName = домен JID (поведение по умолчанию).
	TLSConfig *tls.Config
}

// Factory возвращает chat.TransportFactory, создающую XMPP-транспорты с данной конфигурацией.
func Factory(cfg Config) chat.TransportFactory {
	return func(acc chat.Account) (chat.Transport, error) {
		addr, err := jid.Parse(acc.JID)
		if err != nil {
			return nil, err
		}
		return &transport{cfg: cfg, acc: acc, addr: addr}, nil
	}
}

// transport реализует chat.Transport и chat.SelfNotifier (chat.Roster — в roster.go).
var (
	_ chat.Transport    = (*transport)(nil)
	_ chat.SelfNotifier = (*transport)(nil)
)

// messageBody — стэнза message с текстовым телом (для marshal/unmarshal).
type messageBody struct {
	stanza.Message
	Body string `xml:"body"`
}

type transport struct {
	cfg  Config
	acc  chat.Account
	addr jid.JID
	sess *mxmpp.Session
	ch   chan chat.IncomingMessage
	ctx  context.Context
	stop context.CancelFunc

	// roster/presence: rmu защищает contacts и pending; обновляются из горутины Serve
	// (roster push / presence), читаются из web-обработчиков.
	rmu      sync.Mutex
	contacts map[string]*contactState
	pending  map[string]bool

	// MUC: mmu защищает rooms (ключ — bare JID комнаты); обновляются из горутины Serve
	// (presence участников / групповые сообщения / темы), читаются из web-обработчиков.
	mmu   sync.Mutex
	rooms map[string]*roomState
}

// contactState — запись roster + текущее присутствие одного контакта.
type contactState struct {
	name   string
	sub    string
	online bool
	status string
}

// tlsConfig строит конфигурацию для STARTTLS: за основу берётся cfg.TLSConfig (если задан),
// иначе пустая; ServerName, если не задан явно, выставляется в доменную часть JID. Базовый
// конфиг клонируется, чтобы не мутировать общий для разных учёток объект.
func (t *transport) tlsConfig() *tls.Config {
	var cfg *tls.Config
	if t.cfg.TLSConfig != nil {
		cfg = t.cfg.TLSConfig.Clone()
	} else {
		cfg = &tls.Config{}
	}
	if cfg.ServerName == "" {
		cfg.ServerName = t.addr.Domainpart()
	}
	return cfg
}

func (t *transport) Connect(ctx context.Context) (<-chan chat.IncomingMessage, error) {
	host := t.acc.Server
	if host == "" {
		host = t.addr.Domainpart()
	}
	port := t.acc.Port
	if port == 0 {
		port = 5222
	}
	address := net.JoinHostPort(host, strconv.Itoa(port))

	var contextDialer proxy.ContextDialer
	if t.cfg.directDialer != nil {
		contextDialer = t.cfg.directDialer
	} else {
		baseDialer := &net.Dialer{Timeout: 20 * time.Second}
		socks := t.cfg.TorSOCKS
		if socks == "" {
			socks = "127.0.0.1:9050"
		}
		pd, err := proxy.SOCKS5("tcp", socks, nil, baseDialer)
		if err != nil {
			return nil, err
		}
		var ok bool
		contextDialer, ok = pd.(proxy.ContextDialer)
		if !ok {
			return nil, fmt.Errorf("xmpp: Tor dialer не поддерживает отмену")
		}
	}
	conn, err := contextDialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, err
	}

	tlsCfg := t.tlsConfig()
	session, err := mxmpp.NewClientSession(ctx, t.addr, conn,
		mxmpp.StartTLS(tlsCfg),
		mxmpp.SASL("", t.acc.Password, sasl.ScramSha256, sasl.ScramSha1, sasl.Plain),
		mxmpp.BindResource(),
	)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	runCtx, stop := context.WithCancel(context.Background())
	t.sess = session
	t.ch = make(chan chat.IncomingMessage, 32)
	t.ctx = runCtx
	t.stop = stop
	t.rmu.Lock()
	t.contacts = map[string]*contactState{}
	t.pending = map[string]bool{}
	t.rmu.Unlock()
	t.mmu.Lock()
	t.rooms = map[string]*roomState{}
	t.mmu.Unlock()

	// Объявить присутствие (стать online), чтобы получать сообщения. Отправляем через
	// Send(...Wrap), а НЕ Encode: marshal пустого stanza.Presence по тегам структуры даёт
	// to=""/from="" (jid.JID всегда сериализуется в атрибут, omitempty на struct не работает),
	// и сервер отклоняет такую стэнзу как bad-request — сессия не становится available и
	// входящие сообщения не доставляются. StartElement() корректно опускает пустые to/from.
	if err := session.Send(ctx, stanza.Presence{}.Wrap(nil)); err != nil {
		stop()
		_ = session.Close()
		return nil, err
	}

	mucUserX := xml.Name{Space: nsMUCUser, Local: "x"}
	mucReqX := xml.Name{Space: nsMUC, Local: "x"}
	m := mux.New(stanza.NSClient,
		mux.MessageFunc(stanza.ChatMessage, xml.Name{Local: "body"}, t.onMessage),
		mux.MessageFunc(stanza.NormalMessage, xml.Name{Local: "body"}, t.onMessage),
		// групповые (MUC) сообщения: тело и тема обрабатываются раздельно (mux маршрутизирует
		// по дочернему элементу стэнзы).
		mux.MessageFunc(stanza.GroupChatMessage, xml.Name{Local: "body"}, t.onGroupMessage),
		mux.MessageFunc(stanza.GroupChatMessage, xml.Name{Local: "subject"}, t.onGroupSubject),
		// roster push (IQ set jabber:iq:roster) — сервер шлёт при изменениях подписок.
		roster.Handle(roster.Handler{Push: t.onRosterPush}),
		// presence контактов: онлайн/офлайн и входящие запросы подписки (бездетные presence →
		// wildcard-обработчик; presence с muc#user x уходят к MUC-обработчику ниже).
		mux.PresenceFunc(stanza.AvailablePresence, xml.Name{}, t.onPresence),
		mux.PresenceFunc(stanza.UnavailablePresence, xml.Name{}, t.onPresence),
		mux.PresenceFunc(stanza.SubscribePresence, xml.Name{}, t.onPresence),
		mux.PresenceFunc(stanza.SubscribedPresence, xml.Name{}, t.onPresence),
		mux.PresenceFunc(stanza.UnsubscribedPresence, xml.Name{}, t.onPresence),
		// presence участников MUC (muc#user x): занятость комнаты, завершение захода.
		mux.PresenceFunc(stanza.AvailablePresence, mucUserX, t.onRoomPresence),
		mux.PresenceFunc(stanza.UnavailablePresence, mucUserX, t.onRoomPresence),
		// ошибка захода в комнату (presence type=error c <x xmlns=muc>): напр. занятый ник.
		mux.PresenceFunc(stanza.ErrorPresence, mucReqX, t.onRoomPresenceError),
	)
	go func() {
		defer close(t.ch)
		_ = session.Serve(m) // блокируется до закрытия сессии (Close)
	}()
	// roster.Fetch — это IQ-раунд-трип, требующий уже запущенного Serve; делаем в фоне, чтобы
	// не блокировать Connect на сетевом запросе. UI подтянет контакты при следующем рендере.
	go t.fetchRoster(runCtx)
	return t.ch, nil
}

func (t *transport) onMessage(m stanza.Message, r xmlstream.TokenReadEncoder) error {
	var mb messageBody
	if err := xml.NewTokenDecoder(r).Decode(&mb); err != nil {
		return err
	}
	if mb.Body == "" {
		return nil
	}
	return t.deliver(chat.IncomingMessage{Peer: m.From.Bare().String(), Body: mb.Body, Time: time.Now()})
}

func (t *transport) deliver(msg chat.IncomingMessage) error {
	select {
	case t.ch <- msg:
		return nil
	case <-t.ctx.Done():
		return t.ctx.Err()
	}
}

func (t *transport) Send(ctx context.Context, peer, body string) error {
	to, err := jid.Parse(peer)
	if err != nil {
		return err
	}
	return t.sendTo(ctx, to, body)
}

// NotifySelf отправляет служебное сообщение на собственный bare JID учётки (напоминание себе).
// Открытым текстом и в обход OTR: у самого себя нет собеседника для E2E, а тело по контракту
// chat.SelfNotifier нечувствительно. Реализует chat.SelfNotifier.
func (t *transport) NotifySelf(ctx context.Context, body string) error {
	return t.sendTo(ctx, t.addr.Bare(), body)
}

func (t *transport) sendTo(ctx context.Context, to jid.JID, body string) error {
	// Через Send(...Wrap), а не Encode, по той же причине, что и presence в Connect:
	// Encode выдал бы пустой from="" в стэнзе. StartElement() опускает пустые атрибуты.
	msg := stanza.Message{To: to, Type: stanza.ChatMessage}
	payload := xmlstream.Wrap(
		xmlstream.Token(xml.CharData(body)),
		xml.StartElement{Name: xml.Name{Local: "body"}},
	)
	return t.sess.Send(ctx, msg.Wrap(payload))
}

func (t *transport) Close() error {
	if t.stop != nil {
		t.stop()
	}
	if t.sess != nil {
		return t.sess.Close()
	}
	return nil
}
