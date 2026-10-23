// Package links реализует раздел «Ссылки» Foxhole: приватную коллекцию закладок владельца
// (URL/.onion-адреса) с тегами, заметками и поиском. Третий шифрованный «столп» наряду с
// сейфом (internal/vault) и чатом (internal/chat).
//
// Как и vault/chat, всё хранилище шифруется одним AEAD-блобом под тем же DEK (whole-store blob)
// и лежит в отдельном файле links.dat. Значит, раздел автоматически попадает под duress
// crypto-erase: уничтожается keystore/DEK — и блоб становится инертным (см. internal/contour).
//
// Раздел «Ссылки» — самостоятельный актив в модели угроз: сами адреса раскрывают, какими
// сервисами пользуется владелец. Поэтому at rest хранится строго под DEK, как всё остальное.
package links

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	"foxhole/internal/crypto"
	"foxhole/internal/organize"
)

// ErrNotFound — ссылка не найдена.
var ErrNotFound = errors.New("links: link not found")

// allowedSchemes — схемы, которые разрешено сохранять и делать кликабельными. http/https
// покрывают в т.ч. .onion (это обычный host в http-URL); xmpp — для быстрых переходов к
// собеседникам. Всё прочее (javascript:, data:, file: …) отвергается на вводе, а html/template
// в контексте href санитизирует опасные схемы до #ZgotmplZ как вторая линия обороны.
var allowedSchemes = map[string]bool{"http": true, "https": true, "xmpp": true}

// Link — одна закладка.
type Link struct {
	GroupID   string    `json:"group_id,omitempty"`
	ID        string    `json:"id"`
	Title     string    `json:"title"`
	URL       string    `json:"url"`
	Notes     string    `json:"notes,omitempty"`
	Tags      []string  `json:"tags,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Store — расшифрованная коллекция ссылок в памяти, привязанная к файлу и DEK.
//
// Внутреннего мьютекса нет (в отличие от chat.Store): у ссылок нет фонового писателя, а web
// сериализует доступ через s.mu (withSession). Следуем паттерну vault.Vault один-в-один.
type Store struct {
	path  string
	dek   []byte
	Links []Link `json:"links"`
}

type fileModel struct {
	SchemaVersion int    `json:"schema_version,omitempty"`
	Links         []Link `json:"links"`
}

// ValidURL проверяет и нормализует (обрезает пробелы) URL: разрешены только схемы http/https/xmpp
// и непустой адрес. Возвращает нормализованное значение и ok. Валидация вынесена в пакет ради
// переиспользования и unit-тестов; web-слой вызывает её на вводе.
func ValidURL(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", false
	}
	scheme := strings.ToLower(u.Scheme)
	if !allowedSchemes[scheme] {
		return "", false
	}
	// http/https обязаны иметь host; xmpp — opaque/path (xmpp:user@domain).
	if (scheme == "http" || scheme == "https") && u.Host == "" {
		return "", false
	}
	return raw, true
}

// Create создаёт пустое хранилище по пути path под dek и сохраняет его.
func Create(path string, dek []byte) (*Store, error) {
	s := &Store{path: path, dek: dek, Links: []Link{}}
	if err := s.Save(); err != nil {
		return nil, err
	}
	return s, nil
}

// Open читает и расшифровывает хранилище с диска под dek. Неверный dek → crypto.ErrDecrypt.
func Open(path string, dek []byte) (*Store, error) {
	blob, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	plain, legacy, err := crypto.DecryptDomain(dek, "links-v1", blob)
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
	if fm.SchemaVersion < 0 || fm.SchemaVersion > 2 {
		return nil, errors.New("links: unsupported schema version")
	}
	if fm.Links == nil {
		fm.Links = []Link{}
	}
	s := &Store{path: path, dek: dek, Links: fm.Links}
	if legacy {
		if err := s.Save(); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// OpenOrCreate открывает хранилище, создавая пустое, если файла ещё нет (миграция старых
// контуров, созданных до появления раздела «Ссылки»).
func OpenOrCreate(path string, dek []byte) (*Store, error) {
	s, err := Open(path, dek)
	if errors.Is(err, os.ErrNotExist) {
		return Create(path, dek)
	}
	return s, err
}

// Save сериализует и атомарно записывает зашифрованное хранилище (0o600).
func (s *Store) Save() error {
	return s.saveLinks(s.Links)
}

func (s *Store) saveLinks(next []Link) error {
	plain, err := json.Marshal(fileModel{SchemaVersion: 2, Links: next})
	if err != nil {
		return err
	}
	blob, err := crypto.EncryptDomain(s.dek, "links-v1", plain)
	crypto.Zero(plain)
	if err != nil {
		return err
	}
	return crypto.WriteFileAtomic(s.path, blob, 0o600)
}

// Add добавляет ссылку: присваивает ID (если пуст) и метки времени, затем сохраняет.
func (s *Store) Add(l Link) (Link, error) {
	l.Tags = organize.Tags(l.Tags)
	now := time.Now().UTC()
	if l.ID == "" {
		id, err := newID()
		if err != nil {
			return Link{}, err
		}
		l.ID = id
	}
	l.CreatedAt = now
	l.UpdatedAt = now
	next := append(append([]Link(nil), s.Links...), l)
	if err := s.saveLinks(next); err != nil {
		return Link{}, err
	}
	s.Links = next
	return l, nil
}

// List возвращает копию всех ссылок, отсортированную по заголовку.
func (s *Store) List() []Link {
	out := make([]Link, len(s.Links))
	copy(out, s.Links)
	sort.Slice(out, func(i, j int) bool {
		return strings.ToLower(out[i].Title) < strings.ToLower(out[j].Title)
	})
	return out
}

// AllTags возвращает отсортированный список уникальных тегов всех ссылок. Дедупликация — без
// учёта регистра; в результат попадает первое встреченное написание тега.
func (s *Store) AllTags() []string {
	seen := map[string]string{} // lower → оригинальное написание
	for _, l := range s.Links {
		for _, t := range l.Tags {
			t = strings.TrimSpace(t)
			if t == "" {
				continue
			}
			if lt := strings.ToLower(t); seen[lt] == "" {
				seen[lt] = t
			}
		}
	}
	out := make([]string, 0, len(seen))
	for _, orig := range seen {
		out = append(out, orig)
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i]) < strings.ToLower(out[j]) })
	return out
}

// Filter возвращает ссылки, удовлетворяющие свободному запросу query (подстрока без учёта
// регистра по названию/URL/заметкам/тегам) И тегу tag (точное совпадение без учёта регистра).
// Пустой критерий не ограничивает. Сортировка — как в List.
//
// URL, в отличие от секрета сейфа, в поиск включён намеренно: адрес и есть смысл записи.
func (s *Store) Filter(query, tag string) []Link {
	q := strings.ToLower(strings.TrimSpace(query))
	tg := strings.ToLower(strings.TrimSpace(tag))
	out := make([]Link, 0, len(s.Links))
	for _, l := range s.Links {
		if tg != "" && !linkHasTag(l, tg) {
			continue
		}
		if q != "" && !linkMatches(l, q) {
			continue
		}
		out = append(out, l)
	}
	sort.Slice(out, func(i, j int) bool {
		return strings.ToLower(out[i].Title) < strings.ToLower(out[j].Title)
	})
	return out
}

func linkHasTag(l Link, lowerTag string) bool {
	for _, t := range l.Tags {
		if strings.ToLower(strings.TrimSpace(t)) == lowerTag {
			return true
		}
	}
	return false
}

func linkMatches(l Link, lowerQuery string) bool {
	if strings.Contains(strings.ToLower(l.Title), lowerQuery) ||
		strings.Contains(strings.ToLower(l.URL), lowerQuery) ||
		strings.Contains(strings.ToLower(l.Notes), lowerQuery) {
		return true
	}
	for _, t := range l.Tags {
		if strings.Contains(strings.ToLower(t), lowerQuery) {
			return true
		}
	}
	return false
}

// Find ищет ссылку по точному ID или (без учёта регистра) по заголовку.
func (s *Store) Find(idOrTitle string) (*Link, int, bool) {
	for i := range s.Links {
		if s.Links[i].ID == idOrTitle {
			return &s.Links[i], i, true
		}
	}
	for i := range s.Links {
		if strings.EqualFold(s.Links[i].Title, idOrTitle) {
			return &s.Links[i], i, true
		}
	}
	return nil, -1, false
}

// Update заменяет ссылку с тем же ID и сохраняет (CreatedAt сохраняется, UpdatedAt обновляется).
func (s *Store) Update(l Link) error {
	l.Tags = organize.Tags(l.Tags)
	for i := range s.Links {
		if s.Links[i].ID == l.ID {
			l.CreatedAt = s.Links[i].CreatedAt
			l.UpdatedAt = time.Now().UTC()
			next := append([]Link(nil), s.Links...)
			next[i] = l
			if err := s.saveLinks(next); err != nil {
				return err
			}
			s.Links = next
			return nil
		}
	}
	return ErrNotFound
}

// Delete удаляет ссылку по ID или заголовку и сохраняет.
func (s *Store) Delete(idOrTitle string) error {
	_, idx, ok := s.Find(idOrTitle)
	if !ok {
		return ErrNotFound
	}
	next := append([]Link(nil), s.Links...)
	next = append(next[:idx], next[idx+1:]...)
	if err := s.saveLinks(next); err != nil {
		return err
	}
	s.Links = next
	return nil
}

func newID() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// FilterLabels объединяет текстовый поиск с общим справочником групп и всеми тегами.
func (s *Store) FilterLabels(query, group string, tags []string, groups []organize.Group) []Link {
	var out []Link
	for _, l := range s.Filter(query, "") {
		if organize.Match(groups, organize.Labels{GroupID: l.GroupID, Tags: l.Tags}, group, tags) {
			out = append(out, l)
		}
	}
	return out
}
