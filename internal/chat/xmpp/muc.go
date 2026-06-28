package xmpp

import (
	"context"
	"encoding/xml"
	"fmt"
	"sort"
	"time"

	"mellium.im/xmlstream"
	"mellium.im/xmpp/jid"
	"mellium.im/xmpp/stanza"

	"foxhole/internal/chat"
)

// transport реализует chat.GroupChat (групповые чаты XMPP MUC, XEP-0045).
//
// Реализуем MUC напрямую на stanza-примитивах (а не через mellium.im/xmpp/muc): пакет muc не
// отслеживает участников комнаты (его presence-обработчик реагирует только на наше собственное
// self-presence и не может сосуществовать на mux с пользовательским обработчиком occupant'ов).
// Прямая реализация даёт полный контроль над списком участников/темой и единый стиль с остальным
// этим пакетом (presence/roster тоже обрабатываются напрямую).
var _ chat.GroupChat = (*transport)(nil)

const (
	nsMUC      = "http://jabber.org/protocol/muc"
	nsMUCUser  = "http://jabber.org/protocol/muc#user"
	nsMUCOwner = "http://jabber.org/protocol/muc#owner"
	nsXData    = "jabber:x:data"
)

// roomState — состояние одной комнаты: наш ник, тема и участники (эфемерно, как presence).
type roomState struct {
	nick      string
	subject   string
	occupants map[string]*occupant // ник → роль/аффилиация
	joined    bool
	joinCh    chan error // буфер 1; сигналится один раз при завершении захода (успех/ошибка)
}

type occupant struct {
	role        string
	affiliation string
}

// mucUserPresence — presence с расширением muc#user (item + status-коды + текст статуса).
type mucUserPresence struct {
	stanza.Presence
	X struct {
		Item struct {
			Affiliation string `xml:"affiliation,attr"`
			Role        string `xml:"role,attr"`
			JID         string `xml:"jid,attr"`
		} `xml:"item"`
		Status []struct {
			Code int `xml:"code,attr"`
		} `xml:"status"`
	} `xml:"http://jabber.org/protocol/muc#user x"`
}

// mucErrorPresence — presence type=error в ответ на заход (напр. занятый ник → conflict).
type mucErrorPresence struct {
	stanza.Presence
	Error struct {
		Type       string                       `xml:"type,attr"`
		Conditions []struct{ XMLName xml.Name } `xml:",any"`
	} `xml:"error"`
}

// mucGroupMessage — групповое сообщение (body и/или subject).
type mucGroupMessage struct {
	stanza.Message
	Body    string  `xml:"body"`
	Subject *string `xml:"subject"` // указатель: отличить отсутствие от пустой темы
}

// roomKey нормализует bare JID комнаты для ключа карты (localpart/domain регистронезависимы).
func roomKey(j jid.JID) string { return j.Bare().String() }

// roomLocked возвращает состояние комнаты (вызывать под t.mmu).
func (t *transport) roomLocked(key string) *roomState {
	return t.rooms[key]
}

// isRoom сообщает, является ли bare JID комнатой, в которой мы сейчас состоим (для отсева
// MUC-presence из 1:1 roster). Берёт t.mmu; не вызывать под ним.
func (t *transport) isRoom(bare jid.JID) bool {
	t.mmu.Lock()
	defer t.mmu.Unlock()
	return t.rooms[roomKey(bare)] != nil
}

// --- chat.GroupChat ---

func (t *transport) JoinRoom(ctx context.Context, roomJID, nick string) error {
	room, err := jid.Parse(roomJID)
	if err != nil {
		return err
	}
	room = room.Bare()
	full, err := room.WithResource(nick)
	if err != nil {
		return err
	}
	key := roomKey(room)

	t.mmu.Lock()
	if rs := t.roomLocked(key); rs != nil {
		t.mmu.Unlock()
		return nil // уже зашли (или заходим) — идемпотентно
	}
	rs := &roomState{nick: nick, occupants: map[string]*occupant{}, joinCh: make(chan error, 1)}
	t.rooms[key] = rs
	t.mmu.Unlock()

	// Заход: presence на room@conf/nick с <x xmlns=muc><history maxchars=0/></x> — без реплея
	// истории (свою историю мы храним локально; реплей на каждом перезаходе давал бы дубли).
	hist := xmlstream.Wrap(nil, xml.StartElement{
		Name: xml.Name{Local: "history"},
		Attr: []xml.Attr{{Name: xml.Name{Local: "maxchars"}, Value: "0"}},
	})
	payload := xmlstream.Wrap(hist, xml.StartElement{Name: xml.Name{Space: nsMUC, Local: "x"}})
	if err := t.sess.Send(ctx, stanza.Presence{To: full}.Wrap(payload)); err != nil {
		t.dropRoom(key)
		return err
	}

	select {
	case err := <-rs.joinCh:
		if err != nil {
			t.dropRoom(key)
		}
		return err
	case <-ctx.Done():
		t.dropRoom(key)
		return ctx.Err()
	}
}

func (t *transport) dropRoom(key string) {
	t.mmu.Lock()
	delete(t.rooms, key)
	t.mmu.Unlock()
}

func (t *transport) LeaveRoom(ctx context.Context, roomJID string) error {
	room, err := jid.Parse(roomJID)
	if err != nil {
		return err
	}
	room = room.Bare()
	key := roomKey(room)
	t.mmu.Lock()
	rs := t.roomLocked(key)
	t.mmu.Unlock()
	if rs == nil {
		return nil
	}
	full, err := room.WithResource(rs.nick)
	if err != nil {
		return err
	}
	sendErr := t.sess.Send(ctx, stanza.Presence{To: full, Type: stanza.UnavailablePresence}.Wrap(nil))
	t.dropRoom(key)
	return sendErr
}

func (t *transport) SendRoom(ctx context.Context, roomJID, body string) error {
	return t.sendGroupChild(ctx, roomJID, "body", body)
}

func (t *transport) SetSubject(ctx context.Context, roomJID, subject string) error {
	return t.sendGroupChild(ctx, roomJID, "subject", subject)
}

// sendGroupChild шлёт в комнату groupchat-стэнзу с единственным текстовым дочерним элементом
// (<body> или <subject>). Через Send(...Wrap), а не Encode, по той же причине, что и sendTo:
// Encode выдал бы пустой from="".
func (t *transport) sendGroupChild(ctx context.Context, roomJID, elem, text string) error {
	to, err := jid.Parse(roomJID)
	if err != nil {
		return err
	}
	msg := stanza.Message{To: to.Bare(), Type: stanza.GroupChatMessage}
	payload := xmlstream.Wrap(
		xmlstream.Token(xml.CharData(text)),
		xml.StartElement{Name: xml.Name{Local: elem}},
	)
	return t.sess.Send(ctx, msg.Wrap(payload))
}

func (t *transport) Occupants(roomJID string) []chat.Occupant {
	room, err := jid.Parse(roomJID)
	if err != nil {
		return nil
	}
	key := roomKey(room.Bare())
	t.mmu.Lock()
	defer t.mmu.Unlock()
	rs := t.roomLocked(key)
	if rs == nil {
		return nil
	}
	out := make([]chat.Occupant, 0, len(rs.occupants))
	for nick, oc := range rs.occupants {
		out = append(out, chat.Occupant{
			Nick: nick, Role: oc.role, Affiliation: oc.affiliation, Self: nick == rs.nick,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Nick < out[j].Nick })
	return out
}

func (t *transport) Subject(roomJID string) string {
	room, err := jid.Parse(roomJID)
	if err != nil {
		return ""
	}
	key := roomKey(room.Bare())
	t.mmu.Lock()
	defer t.mmu.Unlock()
	if rs := t.roomLocked(key); rs != nil {
		return rs.subject
	}
	return ""
}

// --- обработчики стэнз MUC (вызываются из горутины Serve) ---

// onRoomPresence обрабатывает presence участников (muc#user x): онлайн/офлайн + завершение захода.
func (t *transport) onRoomPresence(p stanza.Presence, r xmlstream.TokenReadEncoder) error {
	nick := p.From.Resourcepart()
	if nick == "" {
		return nil // presence самой комнаты — не участник (декодировать не нужно)
	}
	var mp mucUserPresence
	if err := xml.NewTokenDecoder(r).Decode(&mp); err != nil {
		return err
	}
	key := roomKey(p.From.Bare())

	hasStatus110, hasStatus201 := false, false
	for _, s := range mp.X.Status {
		switch s.Code {
		case 110:
			hasStatus110 = true
		case 201:
			hasStatus201 = true // мы создали комнату — её нужно разблокировать (instant room)
		}
	}

	t.mmu.Lock()
	rs := t.roomLocked(key)
	if rs == nil {
		t.mmu.Unlock()
		return nil // не наша комната
	}
	isSelf := hasStatus110 || nick == rs.nick

	switch p.Type {
	case stanza.AvailablePresence:
		rs.occupants[nick] = &occupant{role: mp.X.Item.Role, affiliation: mp.X.Item.Affiliation}
		if isSelf && !rs.joined {
			rs.joined = true
			signal(rs.joinCh, nil)
		}
	case stanza.UnavailablePresence:
		delete(rs.occupants, nick)
		if isSelf {
			rs.joined = false
		}
	}
	t.mmu.Unlock()

	// Разблокировка только что созданной комнаты — вне mmu (это IQ round-trip). Отправляем
	// «instant room» (пустой конфиг), иначе комната остаётся locked и другие не смогут зайти.
	if hasStatus201 {
		go t.unlockInstantRoom(p.From.Bare())
	}
	return nil
}

// unlockInstantRoom подтверждает дефолтную конфигурацию только что созданной комнаты (XEP-0045
// §10.1.2: submit пустой формы muc#owner), снимая блокировку. Best-effort.
func (t *transport) unlockInstantRoom(room jid.JID) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	form := xmlstream.Wrap(nil, xml.StartElement{
		Name: xml.Name{Space: nsXData, Local: "x"},
		Attr: []xml.Attr{{Name: xml.Name{Local: "type"}, Value: "submit"}},
	})
	query := xmlstream.Wrap(form, xml.StartElement{Name: xml.Name{Space: nsMUCOwner, Local: "query"}})
	resp, err := t.sess.SendIQElement(ctx, query, stanza.IQ{Type: stanza.SetIQ, To: room})
	if err == nil {
		resp.Close()
	}
}

// onRoomPresenceError обрабатывает presence type=error на заход (напр. занятый ник).
func (t *transport) onRoomPresenceError(p stanza.Presence, r xmlstream.TokenReadEncoder) error {
	var ep mucErrorPresence
	_ = xml.NewTokenDecoder(r).Decode(&ep) // best-effort ради условия ошибки
	key := roomKey(p.From.Bare())
	t.mmu.Lock()
	rs := t.roomLocked(key)
	t.mmu.Unlock()
	if rs == nil || rs.joined {
		return nil
	}
	cond := "ошибка"
	if len(ep.Error.Conditions) > 0 {
		cond = ep.Error.Conditions[0].XMLName.Local
	}
	signal(rs.joinCh, fmt.Errorf("muc: не удалось зайти в комнату: %s", cond))
	return nil
}

// onGroupMessage обрабатывает групповое сообщение с телом.
func (t *transport) onGroupMessage(m stanza.Message, r xmlstream.TokenReadEncoder) error {
	var gm mucGroupMessage
	if err := xml.NewTokenDecoder(r).Decode(&gm); err != nil {
		return err
	}
	if gm.Body == "" {
		return nil
	}
	nick := m.From.Resourcepart()
	key := roomKey(m.From.Bare())

	t.mmu.Lock()
	rs := t.roomLocked(key)
	var out bool
	if rs != nil {
		out = nick == rs.nick
	}
	t.mmu.Unlock()
	if rs == nil {
		return nil // не наша комната
	}

	select {
	case t.ch <- chat.IncomingMessage{
		Peer: m.From.Bare().String(), Body: gm.Body, Nick: nick,
		Room: true, Out: out, Time: time.Now(),
	}:
	default: // буфер полон — отбрасываем, чтобы не блокировать Serve
	}
	return nil
}

// onGroupSubject обрабатывает изменение темы комнаты (groupchat message с <subject>).
func (t *transport) onGroupSubject(m stanza.Message, r xmlstream.TokenReadEncoder) error {
	var gm mucGroupMessage
	if err := xml.NewTokenDecoder(r).Decode(&gm); err != nil {
		return err
	}
	if gm.Subject == nil {
		return nil
	}
	key := roomKey(m.From.Bare())
	t.mmu.Lock()
	if rs := t.roomLocked(key); rs != nil {
		rs.subject = *gm.Subject
	}
	t.mmu.Unlock()
	return nil
}

// signal неблокирующе отправляет результат в канал захода (буфер 1; повторные сигналы игнорятся).
func signal(ch chan error, err error) {
	select {
	case ch <- err:
	default:
	}
}
