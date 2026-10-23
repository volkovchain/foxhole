package xmpp

import (
	"context"
	"encoding/xml"
	"sort"

	"mellium.im/xmlstream"
	"mellium.im/xmpp/jid"
	"mellium.im/xmpp/roster"
	"mellium.im/xmpp/stanza"

	"foxhole/internal/chat"
)

// transport реализует chat.Roster.
var _ chat.Roster = (*transport)(nil)

// presencePayload — presence с возможными <show>/<status> (для извлечения текста статуса).
type presencePayload struct {
	stanza.Presence
	Show   string `xml:"show"`
	Status string `xml:"status"`
}

// fetchRoster запрашивает roster у сервера и наполняет contacts. Требует уже запущенного Serve
// (IQ-раунд-трип). Ошибки не фатальны — чат работает и без полного roster.
func (t *transport) fetchRoster(ctx context.Context) {
	iter := roster.Fetch(ctx, t.sess)
	defer func() { _ = iter.Close() }()
	for iter.Next() {
		item := iter.Item()
		j := item.JID.Bare().String()
		if j == "" {
			continue
		}
		t.rmu.Lock()
		c := t.contactLocked(j)
		c.name = item.Name
		c.sub = item.Subscription
		t.rmu.Unlock()
	}
}

// onRosterPush обрабатывает roster push от сервера (изменения подписок/имён/удаления).
func (t *transport) onRosterPush(_ string, item roster.Item) error {
	j := item.JID.Bare().String()
	if j == "" {
		return nil
	}
	t.rmu.Lock()
	defer t.rmu.Unlock()
	if item.Subscription == "remove" {
		delete(t.contacts, j)
		delete(t.pending, j)
		return nil
	}
	c := t.contactLocked(j)
	c.name = item.Name
	c.sub = item.Subscription
	return nil
}

// onPresence обрабатывает входящее presence: онлайн/офлайн, статус и запросы подписки.
func (t *transport) onPresence(p stanza.Presence, r xmlstream.TokenReadEncoder) error {
	var pp presencePayload
	_ = xml.NewTokenDecoder(r).Decode(&pp) // best-effort ради <status>

	from := p.From.Bare().String()
	if from == "" || from == t.addr.Bare().String() {
		return nil // игнорируем пустые и собственное присутствие
	}
	// Presence от MUC-комнат (в т.ч. бездетные, которые ejabberd шлёт по occupant'ам) не должны
	// попадать в roster/контакты 1:1 — их обрабатывает MUC-слой. Иначе bare JID комнаты осел бы
	// как «контакт».
	if t.isRoom(p.From.Bare()) {
		return nil
	}

	t.rmu.Lock()
	defer t.rmu.Unlock()
	switch p.Type {
	case stanza.SubscribePresence:
		t.pending[from] = true
	case stanza.UnavailablePresence:
		if c := t.contacts[from]; c != nil {
			c.online = false
			c.status = pp.Status
		}
	case stanza.AvailablePresence:
		c := t.contactLocked(from)
		c.online = true
		c.status = pp.Status
	case stanza.UnsubscribedPresence:
		if c := t.contacts[from]; c != nil {
			c.online = false
		}
	}
	return nil
}

// contactLocked возвращает (создавая при необходимости) запись контакта. Вызывать под t.rmu.
func (t *transport) contactLocked(j string) *contactState {
	c := t.contacts[j]
	if c == nil {
		c = &contactState{}
		t.contacts[j] = c
	}
	return c
}

// --- chat.Roster ---

func (t *transport) Contacts() []chat.Contact {
	t.rmu.Lock()
	defer t.rmu.Unlock()
	out := make([]chat.Contact, 0, len(t.contacts))
	for j, c := range t.contacts {
		out = append(out, chat.Contact{
			JID: j, Name: c.name, Subscription: c.sub, Online: c.online, Status: c.status,
		})
	}
	sort.Slice(out, func(i, k int) bool { return out[i].JID < out[k].JID })
	return out
}

func (t *transport) PendingRequests() []string {
	t.rmu.Lock()
	defer t.rmu.Unlock()
	out := make([]string, 0, len(t.pending))
	for j := range t.pending {
		out = append(out, j)
	}
	sort.Strings(out)
	return out
}

func (t *transport) AddContact(ctx context.Context, jidStr, name string) error {
	to, err := jid.Parse(jidStr)
	if err != nil {
		return err
	}
	if err := roster.Set(ctx, t.sess, roster.Item{JID: to, Name: name}); err != nil {
		return err
	}
	// Запросить подписку на присутствие контакта.
	return t.sess.Send(ctx, stanza.Presence{To: to, Type: stanza.SubscribePresence}.Wrap(nil))
}

func (t *transport) RemoveContact(ctx context.Context, jidStr string) error {
	to, err := jid.Parse(jidStr)
	if err != nil {
		return err
	}
	if err := roster.Delete(ctx, t.sess, to); err != nil {
		return err
	}
	bare := to.Bare().String()
	t.rmu.Lock()
	delete(t.contacts, bare)
	delete(t.pending, bare)
	t.rmu.Unlock()
	return nil
}

func (t *transport) Approve(ctx context.Context, jidStr string) error {
	to, err := jid.Parse(jidStr)
	if err != nil {
		return err
	}
	// Одобрить их подписку (дать им видеть наше присутствие).
	if err := t.sess.Send(ctx, stanza.Presence{To: to, Type: stanza.SubscribedPresence}.Wrap(nil)); err != nil {
		return err
	}
	// Добавить в свой roster и запросить взаимную подписку.
	if err := roster.Set(ctx, t.sess, roster.Item{JID: to}); err != nil {
		return err
	}
	if err := t.sess.Send(ctx, stanza.Presence{To: to, Type: stanza.SubscribePresence}.Wrap(nil)); err != nil {
		return err
	}
	t.rmu.Lock()
	delete(t.pending, to.Bare().String())
	t.rmu.Unlock()
	return nil
}

func (t *transport) Deny(ctx context.Context, jidStr string) error {
	to, err := jid.Parse(jidStr)
	if err != nil {
		return err
	}
	if err := t.sess.Send(ctx, stanza.Presence{To: to, Type: stanza.UnsubscribedPresence}.Wrap(nil)); err != nil {
		return err
	}
	t.rmu.Lock()
	delete(t.pending, to.Bare().String())
	t.rmu.Unlock()
	return nil
}
