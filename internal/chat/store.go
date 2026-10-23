// Package chat реализует чат-составляющую Foxhole: учётные записи XMPP, история переписки
// и движок поверх абстрактного транспорта. Данные хранятся в отдельном файле chat.dat,
// зашифрованном тем же DEK, что и сейф, — то есть тоже попадают под duress crypto-erase.
//
// M3-упрощение: история шифруется одним блобом (как и сейф); для персонального объёма
// приемлемо. Секреты учёток XMPP лежат в этом же зашифрованном файле.
package chat

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"foxhole/internal/crypto"
)

// ErrNotFound — учётка или диалог не найдены.
var ErrNotFound = errors.New("chat: not found")

// Account — учётная запись XMPP. Password хранится зашифрованным (в составе chat.dat).
type Account struct {
	ID       string `json:"id"`
	JID      string `json:"jid"`              // user@domain
	Password string `json:"password"`         // пароль XMPP-аккаунта
	Server   string `json:"server,omitempty"` // переопределение хоста подключения (напр. .onion)
	Port     int    `json:"port,omitempty"`   // по умолчанию 5222
	UseTor   bool   `json:"use_tor"`          // маршрутизировать через Tor SOCKS5
}

// Message — одно сообщение. Для 1:1 Peer — bare JID собеседника; для групповых (MUC)
// Room=true, Peer — bare JID комнаты, Nick — ник отправителя в комнате.
type Message struct {
	ID      string    `json:"id"`
	Account string    `json:"account"` // ID учётки
	Peer    string    `json:"peer"`    // bare JID собеседника (1:1) или комнаты (MUC)
	Out     bool      `json:"out"`     // true = исходящее
	Body    string    `json:"body"`
	Time    time.Time `json:"time"`
	Room    bool      `json:"room,omitempty"` // true = групповое (MUC) сообщение
	Nick    string    `json:"nick,omitempty"` // ник отправителя в комнате (только для Room)
}

// Room — групповой чат (MUC), в котором состоит учётка. Персистится, чтобы переподключаться
// и перезаходить в комнаты автоматически и показывать их в UI до подключения. Источник истины
// по «в каких я комнатах» — локальный (в отличие от roster, который тянется с сервера).
type Room struct {
	Account string `json:"account"` // ID учётки
	JID     string `json:"jid"`     // bare JID комнаты (room@conference.server)
	Nick    string `json:"nick"`    // наш ник в комнате
}

// Conversation — сводка диалога с собеседником (вычисляется из сообщений).
type Conversation struct {
	Peer     string
	LastBody string
	LastTime time.Time
	LastOut  bool
	Unread   int
}

// RoomConversation — сводка по групповому чату (вычисляется из persisted Room + сообщений).
type RoomConversation struct {
	JID      string
	Nick     string
	LastBody string
	LastNick string // ник автора последнего сообщения
	LastTime time.Time
	Unread   int
}

// Store — расшифрованное хранилище чата в памяти, привязанное к файлу и DEK.
// Потокобезопасно: движок пишет входящие из горутины, web читает из обработчиков.
type Store struct {
	mu       sync.Mutex
	path     string
	dek      []byte
	accounts []Account
	messages []Message
	rooms    []Room
	reads    map[string]time.Time // ключ account|peer → время последнего прочтения
	otrKeys  map[string][]byte    // ID учётки → сериализованный долговременный OTR-ключ
}

type fileModel struct {
	Accounts []Account            `json:"accounts"`
	Messages []Message            `json:"messages"`
	Rooms    []Room               `json:"rooms,omitempty"`
	Reads    map[string]time.Time `json:"reads"`
	OTRKeys  map[string][]byte    `json:"otr_keys,omitempty"`
}

// Create создаёт пустое хранилище чата.
func Create(path string, dek []byte) (*Store, error) {
	s := &Store{path: path, dek: dek, reads: map[string]time.Time{}, otrKeys: map[string][]byte{}}
	if err := s.Save(); err != nil {
		return nil, err
	}
	return s, nil
}

// Open читает и расшифровывает хранилище под dek.
func Open(path string, dek []byte) (*Store, error) {
	blob, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	plain, legacy, err := crypto.DecryptDomain(dek, "chat-v1", blob)
	if err != nil {
		return nil, err
	}
	defer crypto.Zero(plain)
	var fm fileModel
	dec := json.NewDecoder(bytes.NewReader(plain))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&fm); err != nil {
		return nil, err
	}
	if fm.Reads == nil {
		fm.Reads = map[string]time.Time{}
	}
	if fm.OTRKeys == nil {
		fm.OTRKeys = map[string][]byte{}
	}
	s := &Store{path: path, dek: dek, accounts: fm.Accounts, messages: fm.Messages, rooms: fm.Rooms, reads: fm.Reads, otrKeys: fm.OTRKeys}
	if legacy {
		if err := s.Save(); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// OpenOrCreate открывает хранилище, создавая пустое, если файла ещё нет (миграция старых
// контуров, созданных до появления чата).
func OpenOrCreate(path string, dek []byte) (*Store, error) {
	s, err := Open(path, dek)
	if errors.Is(err, os.ErrNotExist) {
		return Create(path, dek)
	}
	return s, err
}

// Save сериализует и атомарно записывает зашифрованное хранилище.
func (s *Store) Save() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saveLocked()
}

func (s *Store) saveLocked() error {
	return s.saveModelLocked(s.modelLocked())
}

func (s *Store) saveModelLocked(fm fileModel) error {
	plain, err := json.Marshal(fm)
	if err != nil {
		return err
	}
	blob, err := crypto.EncryptDomain(s.dek, "chat-v1", plain)
	crypto.Zero(plain)
	if err != nil {
		return err
	}
	return crypto.WriteFileAtomic(s.path, blob, 0o600)
}

func (s *Store) modelLocked() fileModel {
	fm := fileModel{
		Accounts: append([]Account(nil), s.accounts...),
		Messages: append([]Message(nil), s.messages...),
		Rooms:    append([]Room(nil), s.rooms...),
		Reads:    make(map[string]time.Time, len(s.reads)),
		OTRKeys:  make(map[string][]byte, len(s.otrKeys)),
	}
	for k, v := range s.reads {
		fm.Reads[k] = v
	}
	for k, v := range s.otrKeys {
		fm.OTRKeys[k] = append([]byte(nil), v...)
	}
	return fm
}

func (s *Store) commitLocked(fm fileModel) error {
	if err := s.saveModelLocked(fm); err != nil {
		return err
	}
	s.accounts = fm.Accounts
	s.messages = fm.Messages
	s.rooms = fm.Rooms
	s.reads = fm.Reads
	s.otrKeys = fm.OTRKeys
	return nil
}

// --- учётки ---

// AddAccount добавляет учётку (присваивает ID, проставляет порт по умолчанию) и сохраняет.
func (s *Store) AddAccount(a Account) (Account, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if a.ID == "" {
		a.ID = newID()
	}
	if a.Port == 0 {
		a.Port = 5222
	}
	fm := s.modelLocked()
	fm.Accounts = append(fm.Accounts, a)
	if err := s.commitLocked(fm); err != nil {
		return Account{}, err
	}
	return a, nil
}

// ListAccounts возвращает копию списка учёток.
func (s *Store) ListAccounts() []Account {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Account, len(s.accounts))
	copy(out, s.accounts)
	return out
}

// FindAccount ищет учётку по ID или JID.
func (s *Store) FindAccount(idOrJID string) (Account, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, a := range s.accounts {
		if a.ID == idOrJID || strings.EqualFold(a.JID, idOrJID) {
			return a, true
		}
	}
	return Account{}, false
}

// DeleteAccount удаляет учётку и все её сообщения.
func (s *Store) DeleteAccount(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	idx := -1
	for i, a := range s.accounts {
		if a.ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return ErrNotFound
	}
	fm := s.modelLocked()
	fm.Accounts = append(fm.Accounts[:idx], fm.Accounts[idx+1:]...)
	kept := fm.Messages[:0]
	for _, m := range fm.Messages {
		if m.Account != id {
			kept = append(kept, m)
		}
	}
	fm.Messages = kept
	keptRooms := fm.Rooms[:0]
	for _, rm := range fm.Rooms {
		if rm.Account != id {
			keptRooms = append(keptRooms, rm)
		}
	}
	fm.Rooms = keptRooms
	delete(fm.OTRKeys, id)
	return s.commitLocked(fm)
}

// OTRKey возвращает сериализованный долговременный OTR-ключ учётки (если есть).
func (s *Store) OTRKey(accID string) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k, ok := s.otrKeys[accID]
	return k, ok && len(k) > 0
}

// SetOTRKey сохраняет сериализованный OTR-ключ учётки (под тем же DEK → попадает под duress
// crypto-erase вместе со всем chat.dat).
func (s *Store) SetOTRKey(accID string, raw []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	fm := s.modelLocked()
	fm.OTRKeys[accID] = append([]byte(nil), raw...)
	return s.commitLocked(fm)
}

// --- сообщения ---

// AppendIncoming сохраняет входящее сообщение.
func (s *Store) AppendIncoming(account, peer, body string, t time.Time) (Message, error) {
	return s.append(Message{Account: account, Peer: peer, Out: false, Body: body, Time: t})
}

// AppendOutgoing сохраняет исходящее сообщение.
func (s *Store) AppendOutgoing(account, peer, body string, t time.Time) (Message, error) {
	return s.append(Message{Account: account, Peer: peer, Out: true, Body: body, Time: t})
}

func (s *Store) append(m Message) (Message, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if m.ID == "" {
		m.ID = newID()
	}
	if m.Time.IsZero() {
		m.Time = time.Now().UTC()
	} else {
		m.Time = m.Time.UTC()
	}
	fm := s.modelLocked()
	fm.Messages = append(fm.Messages, m)
	if err := s.commitLocked(fm); err != nil {
		return Message{}, err
	}
	return m, nil
}

// Thread возвращает сообщения диалога 1:1 account↔peer, отсортированные по времени.
// Групповые (MUC) сообщения сюда не попадают — для них RoomThread.
func (s *Store) Thread(account, peer string) []Message {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Message
	for _, m := range s.messages {
		if m.Room {
			continue
		}
		if m.Account == account && strings.EqualFold(m.Peer, peer) {
			out = append(out, m)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Time.Before(out[j].Time) })
	return out
}

// MessagesAfter возвращает сообщения треда (1:1 при room=false, комнаты при room=true) строго
// ПОСЛЕ сообщения с afterID — по позиции в отсортированном по времени порядке. Если afterID пуст
// или не найден (например, история подрезана на клиенте), возвращает весь хвост, но не более
// последних limit (limit<=0 — без ограничения). Курсор по ID устойчивее курсора по времени
// (одинаковые метки), а вызывающий дедуплицирует по ID, поэтому перекрытие безопасно.
func (s *Store) MessagesAfter(account, peer string, room bool, afterID string, limit int) []Message {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Message
	for _, m := range s.messages {
		if m.Room != room {
			continue
		}
		if m.Account == account && strings.EqualFold(m.Peer, peer) {
			out = append(out, m)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Time.Before(out[j].Time) })
	if afterID != "" {
		for i, m := range out {
			if m.ID == afterID {
				out = out[i+1:]
				break
			}
		}
	}
	if limit > 0 && len(out) > limit {
		out = out[len(out)-limit:]
	}
	return out
}

// Search возвращает сообщения учётки, тело/собеседник/ник которых содержат query (подстрока
// без учёта регистра), отсортированные по УБЫВАНИЮ времени (свежие сверху — как результаты
// поиска, а не как тред). Охватывает и 1:1, и групповые (Room) сообщения. Линейный проход под
// s.mu — персональный масштаб, как Conversations. Пустой query → nil (обычный экран рисует web).
//
// Секретность: тела уже расшифрованы в RAM под DEK на время сессии — нового at-rest-раскрытия
// нет. Запрос сюда приходит из web-слоя и не логируется.
func (s *Store) Search(account, query string) []Message {
	q := strings.ToLower(strings.TrimSpace(query))
	if q == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Message
	for _, m := range s.messages {
		if m.Account != account {
			continue
		}
		if strings.Contains(strings.ToLower(m.Body), q) ||
			strings.Contains(strings.ToLower(m.Peer), q) ||
			strings.Contains(strings.ToLower(m.Nick), q) {
			out = append(out, m)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Time.After(out[j].Time) })
	return out
}

// Conversations возвращает сводки диалогов 1:1 учётки, отсортированные по убыванию времени.
// Групповые чаты сюда не входят — для них RoomConversations.
func (s *Store) Conversations(account string) []Conversation {
	s.mu.Lock()
	defer s.mu.Unlock()
	agg := map[string]*Conversation{}
	for _, m := range s.messages {
		if m.Account != account || m.Room {
			continue
		}
		c := agg[m.Peer]
		if c == nil {
			c = &Conversation{Peer: m.Peer}
			agg[m.Peer] = c
		}
		if m.Time.After(c.LastTime) {
			c.LastTime = m.Time
			c.LastBody = m.Body
			c.LastOut = m.Out
		}
		if !m.Out && m.Time.After(s.reads[key(account, m.Peer)]) {
			c.Unread++
		}
	}
	out := make([]Conversation, 0, len(agg))
	for _, c := range agg {
		out = append(out, *c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].LastTime.After(out[j].LastTime) })
	return out
}

// MarkRead помечает диалог прочитанным на момент t.
func (s *Store) MarkRead(account, peer string, t time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	fm := s.modelLocked()
	fm.Reads[key(account, peer)] = t.UTC()
	return s.commitLocked(fm)
}

// --- групповые чаты (MUC) ---

// AddRoom добавляет (или обновляет ник существующей) комнату учётки. Идемпотентно по (account, jid).
func (s *Store) AddRoom(account, jidStr, nick string) (Room, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.rooms {
		if s.rooms[i].Account == account && strings.EqualFold(s.rooms[i].JID, jidStr) {
			fm := s.modelLocked()
			fm.Rooms[i].Nick = nick
			r := fm.Rooms[i]
			return r, s.commitLocked(fm)
		}
	}
	r := Room{Account: account, JID: jidStr, Nick: nick}
	fm := s.modelLocked()
	fm.Rooms = append(fm.Rooms, r)
	if err := s.commitLocked(fm); err != nil {
		return Room{}, err
	}
	return r, nil
}

// RemoveRoom убирает комнату из списка учётки. Историю сообщений комнаты НЕ удаляет (остаётся
// в треде, пока жив контур); удаляется только при удалении учётки или duress crypto-erase.
func (s *Store) RemoveRoom(account, jidStr string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	fm := s.modelLocked()
	kept := fm.Rooms[:0]
	for _, rm := range fm.Rooms {
		if rm.Account != account || !strings.EqualFold(rm.JID, jidStr) {
			kept = append(kept, rm)
		}
	}
	fm.Rooms = kept
	return s.commitLocked(fm)
}

// Rooms возвращает копию списка комнат учётки.
func (s *Store) Rooms(account string) []Room {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Room
	for _, rm := range s.rooms {
		if rm.Account == account {
			out = append(out, rm)
		}
	}
	return out
}

// FindRoom ищет комнату учётки по bare JID.
func (s *Store) FindRoom(account, jidStr string) (Room, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, rm := range s.rooms {
		if rm.Account == account && strings.EqualFold(rm.JID, jidStr) {
			return rm, true
		}
	}
	return Room{}, false
}

// AppendRoomMessage сохраняет групповое сообщение (room=true). out=true для отражённых нами.
func (s *Store) AppendRoomMessage(account, room, nick, body string, out bool, t time.Time) (Message, error) {
	return s.append(Message{Account: account, Peer: room, Out: out, Body: body, Time: t, Room: true, Nick: nick})
}

// RoomThread возвращает сообщения комнаты, отсортированные по времени.
func (s *Store) RoomThread(account, room string) []Message {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Message
	for _, m := range s.messages {
		if m.Room && m.Account == account && strings.EqualFold(m.Peer, room) {
			out = append(out, m)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Time.Before(out[j].Time) })
	return out
}

// RoomConversations возвращает сводки по комнатам учётки, в которых она СЕЙЧАС состоит
// (persisted-список), отсортированные по убыванию времени последнего сообщения; комнаты без
// сообщений тоже включаются. История вышедших комнат остаётся в store (доступна через RoomThread,
// попадает под duress crypto-erase), но в списке не показывается — список = «где я сейчас».
func (s *Store) RoomConversations(account string) []RoomConversation {
	s.mu.Lock()
	defer s.mu.Unlock()
	agg := map[string]*RoomConversation{}
	for _, rm := range s.rooms {
		if rm.Account == account {
			agg[strings.ToLower(rm.JID)] = &RoomConversation{JID: rm.JID, Nick: rm.Nick}
		}
	}
	for _, m := range s.messages {
		if !m.Room || m.Account != account {
			continue
		}
		c := agg[strings.ToLower(m.Peer)]
		if c == nil {
			continue // сообщение от комнаты, из которой вышли — в списке не показываем
		}
		if m.Time.After(c.LastTime) {
			c.LastTime = m.Time
			c.LastBody = m.Body
			c.LastNick = m.Nick
		}
		if !m.Out && m.Time.After(s.reads[key(account, m.Peer)]) {
			c.Unread++
		}
	}
	out := make([]RoomConversation, 0, len(agg))
	for _, c := range agg {
		out = append(out, *c)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].LastTime.Equal(out[j].LastTime) {
			return out[i].JID < out[j].JID
		}
		return out[i].LastTime.After(out[j].LastTime)
	})
	return out
}

func key(account, peer string) string { return account + "|" + strings.ToLower(peer) }

func newID() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand failed: " + err.Error())
	}
	return hex.EncodeToString(b)
}
