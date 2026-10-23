// Package vault реализует хранилище доступов Foxhole: записи (пароли, ключи, токены,
// заметки), версионирование секретов и напоминания о ротации.
//
// M1-упрощение: весь vault шифруется одним AEAD-блобом под DEK (whole-vault blob), а не
// по-записям. Для персонального масштаба этого достаточно; crypto-erase работает одинаково
// (уничтожается keystore, после чего блоб инертен). Переход на per-record/BoltDB — позже.
//
// Известное ограничение: секреты в памяти лежат как Go-string (неизменяемые, не затираются).
// В CLI процесс короткоживущий; для долгоживущего демона (M2+) это будет пересмотрено.
package vault

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"sort"
	"strings"
	"time"

	"foxhole/internal/crypto"
	"foxhole/internal/organize"
)

// ErrNotFound — запись не найдена.
var ErrNotFound = errors.New("vault: record not found")

// RecordType — тип записи доступа.
type RecordType string

const (
	TypePassword RecordType = "password"
	TypeSSHKey   RecordType = "ssh-key"
	TypeAPIToken RecordType = "api-token"
	TypeNote     RecordType = "note"
	TypeTOTP     RecordType = "totp"
)

// SecretVersion — архивная версия секрета (при ротации/изменении).
type SecretVersion struct {
	Secret     string    `json:"secret"`
	ReplacedAt time.Time `json:"replaced_at"`
}

// Record — единица хранения доступа.
type Record struct {
	GroupID            string          `json:"group_id,omitempty"`
	ID                 string          `json:"id"`
	Title              string          `json:"title"`
	Type               RecordType      `json:"type"`
	Username           string          `json:"username,omitempty"`
	Secret             string          `json:"secret,omitempty"`
	Host               string          `json:"host,omitempty"`
	Tags               []string        `json:"tags,omitempty"`
	Notes              string          `json:"notes,omitempty"`
	CreatedAt          time.Time       `json:"created_at"`
	UpdatedAt          time.Time       `json:"updated_at"`
	RotationPeriodDays int             `json:"rotation_period_days,omitempty"`
	LastRotatedAt      time.Time       `json:"last_rotated_at,omitempty"`
	History            []SecretVersion `json:"history,omitempty"`

	// Параметры TOTP (тип TypeTOTP): не-секретные, нормализуются при вводе из otpauth://-URI
	// или дефолтятся SHA1/6/30. Сам сид 2FA лежит в Secret (шифруется под DEK и исключён из
	// поиска — как остальные секреты). В Filter эти поля намеренно не участвуют.
	TOTPAlgo   string `json:"totp_algo,omitempty"`
	TOTPDigits int    `json:"totp_digits,omitempty"`
	TOTPPeriod int    `json:"totp_period,omitempty"`
}

// NextRotationDue возвращает дату следующей ротации (база + период) и ok=false, если
// ротация для записи не настроена.
func (r Record) NextRotationDue() (time.Time, bool) {
	if r.RotationPeriodDays <= 0 {
		return time.Time{}, false
	}
	base := r.LastRotatedAt
	if base.IsZero() {
		base = r.CreatedAt
	}
	return base.AddDate(0, 0, r.RotationPeriodDays), true
}

// RotationOverdue сообщает, просрочена ли ротация на момент now.
func (r Record) RotationOverdue(now time.Time) bool {
	due, ok := r.NextRotationDue()
	if !ok {
		return false
	}
	return now.After(due)
}

// Vault — расшифрованное хранилище в памяти, привязанное к файлу и DEK.
type Vault struct {
	groups  []organize.Group
	path    string
	dek     []byte
	Records []Record `json:"records"`
}

type fileModel struct {
	SchemaVersion int              `json:"schema_version,omitempty"`
	Groups        []organize.Group `json:"groups,omitempty"`
	Records       []Record         `json:"records"`
}

// Create создаёт пустой vault по пути path, зашифрованный под dek, и сохраняет его.
func Create(path string, dek []byte) (*Vault, error) {
	v := &Vault{path: path, dek: dek, Records: []Record{}}
	if err := v.Save(); err != nil {
		return nil, err
	}
	return v, nil
}

// Open читает и расшифровывает vault с диска под dek. Неверный dek → crypto.ErrDecrypt.
func Open(path string, dek []byte) (*Vault, error) {
	blob, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	plain, legacy, err := crypto.DecryptDomain(dek, "vault-v1", blob)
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
		return nil, errors.New("vault: unsupported schema version")
	}
	if err := validateGroups(fm.Groups); err != nil {
		return nil, err
	}
	if fm.Records == nil {
		fm.Records = []Record{}
	}
	v := &Vault{path: path, dek: dek, Records: fm.Records, groups: fm.Groups}
	if legacy {
		if err := v.Save(); err != nil {
			return nil, err
		}
	}
	return v, nil
}

// Save сериализует и атомарно записывает зашифрованный vault.
func (v *Vault) Save() error {
	return v.saveRecords(v.Records)
}

func (v *Vault) saveRecords(records []Record) error {
	return v.saveModel(fileModel{SchemaVersion: 2, Records: records, Groups: v.groups})
}

func (v *Vault) saveModel(model fileModel) error {
	plain, err := json.Marshal(model)
	if err != nil {
		return err
	}
	blob, err := crypto.EncryptDomain(v.dek, "vault-v1", plain)
	crypto.Zero(plain)
	if err != nil {
		return err
	}
	return crypto.WriteFileAtomic(v.path, blob, 0o600)
}

// Add добавляет запись: присваивает ID (если пуст) и метки времени, затем сохраняет.
func (v *Vault) Add(r Record) (Record, error) {
	r.Tags = organize.Tags(r.Tags)
	now := time.Now().UTC()
	if r.ID == "" {
		id, err := newID()
		if err != nil {
			return Record{}, err
		}
		r.ID = id
	}
	if r.Type == "" {
		r.Type = TypePassword
	}
	r.CreatedAt = now
	r.UpdatedAt = now
	next := append(cloneRecords(v.Records), cloneRecord(r))
	if err := v.saveRecords(next); err != nil {
		return Record{}, err
	}
	v.Records = next
	return r, nil
}

// List возвращает копию всех записей, отсортированную по заголовку.
func (v *Vault) List() []Record {
	out := make([]Record, len(v.Records))
	copy(out, v.Records)
	sort.Slice(out, func(i, j int) bool {
		return strings.ToLower(out[i].Title) < strings.ToLower(out[j].Title)
	})
	return out
}

// AllTags возвращает отсортированный список уникальных тегов всех записей. Дедупликация — без
// учёта регистра; в результат попадает первое встреченное написание тега.
func (v *Vault) AllTags() []string {
	seen := map[string]string{} // lower → оригинальное написание
	for _, r := range v.Records {
		for _, t := range r.Tags {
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

// Filter возвращает записи, удовлетворяющие свободному запросу query (подстрока без учёта
// регистра по названию/логину/хосту/заметкам/тегам — но НЕ по секрету) И тегу tag (точное
// совпадение без учёта регистра). Пустой критерий не ограничивает. Сортировка — как в List.
//
// Секрет в поиск намеренно не входит: совпадение по значению секрета и бесполезно для навигации,
// и нежелательно (лишняя поверхность для утечки содержимого).
func (v *Vault) Filter(query, tag string) []Record {
	q := strings.ToLower(strings.TrimSpace(query))
	tg := strings.ToLower(strings.TrimSpace(tag))
	out := make([]Record, 0, len(v.Records))
	for _, r := range v.Records {
		if tg != "" && !recordHasTag(r, tg) {
			continue
		}
		if q != "" && !recordMatches(r, q) {
			continue
		}
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		return strings.ToLower(out[i].Title) < strings.ToLower(out[j].Title)
	})
	return out
}

func recordHasTag(r Record, lowerTag string) bool {
	for _, t := range r.Tags {
		if strings.ToLower(strings.TrimSpace(t)) == lowerTag {
			return true
		}
	}
	return false
}

func recordMatches(r Record, lowerQuery string) bool {
	if strings.Contains(strings.ToLower(r.Title), lowerQuery) ||
		strings.Contains(strings.ToLower(r.Username), lowerQuery) ||
		strings.Contains(strings.ToLower(r.Host), lowerQuery) ||
		strings.Contains(strings.ToLower(r.Notes), lowerQuery) {
		return true
	}
	for _, t := range r.Tags {
		if strings.Contains(strings.ToLower(t), lowerQuery) {
			return true
		}
	}
	return false
}

// Find ищет запись по точному ID или (без учёта регистра) по заголовку.
func (v *Vault) Find(idOrTitle string) (*Record, int, bool) {
	for i := range v.Records {
		if v.Records[i].ID == idOrTitle {
			return &v.Records[i], i, true
		}
	}
	for i := range v.Records {
		if strings.EqualFold(v.Records[i].Title, idOrTitle) {
			return &v.Records[i], i, true
		}
	}
	return nil, -1, false
}

// Update заменяет запись с тем же ID и сохраняет.
func (v *Vault) Update(r Record) error {
	r.Tags = organize.Tags(r.Tags)
	for i := range v.Records {
		if v.Records[i].ID == r.ID {
			r.CreatedAt = v.Records[i].CreatedAt
			r.UpdatedAt = time.Now().UTC()
			next := cloneRecords(v.Records)
			next[i] = cloneRecord(r)
			if err := v.saveRecords(next); err != nil {
				return err
			}
			v.Records = next
			return nil
		}
	}
	return ErrNotFound
}

// Delete удаляет запись по ID или заголовку и сохраняет.
func (v *Vault) Delete(idOrTitle string) error {
	_, idx, ok := v.Find(idOrTitle)
	if !ok {
		return ErrNotFound
	}
	next := cloneRecords(v.Records)
	next = append(next[:idx], next[idx+1:]...)
	if err := v.saveRecords(next); err != nil {
		return err
	}
	v.Records = next
	return nil
}

// Rotate заменяет секрет записи новым значением, архивируя предыдущее в History и
// обновляя LastRotatedAt. now передаётся явно (тестируемость).
func (v *Vault) Rotate(idOrTitle, newSecret string, now time.Time) error {
	rec, idx, ok := v.Find(idOrTitle)
	if !ok {
		return ErrNotFound
	}
	next := cloneRecords(v.Records)
	if rec.Secret != "" {
		next[idx].History = append(next[idx].History, SecretVersion{
			Secret:     rec.Secret,
			ReplacedAt: now.UTC(),
		})
	}
	next[idx].Secret = newSecret
	next[idx].LastRotatedAt = now.UTC()
	next[idx].UpdatedAt = now.UTC()
	if err := v.saveRecords(next); err != nil {
		return err
	}
	v.Records = next
	return nil
}

func cloneRecords(in []Record) []Record {
	out := make([]Record, len(in))
	for i := range in {
		out[i] = cloneRecord(in[i])
	}
	return out
}

func cloneRecord(in Record) Record {
	in.Tags = append([]string(nil), in.Tags...)
	in.History = append([]SecretVersion(nil), in.History...)
	return in
}

// DueForRotation возвращает записи, у которых ротация просрочена на момент now,
// отсортированные по дате (самые просроченные первыми).
func (v *Vault) DueForRotation(now time.Time) []Record {
	var due []Record
	for _, r := range v.Records {
		if r.RotationOverdue(now) {
			due = append(due, r)
		}
	}
	sort.Slice(due, func(i, j int) bool {
		di, _ := due[i].NextRotationDue()
		dj, _ := due[j].NextRotationDue()
		return di.Before(dj)
	})
	return due
}

func newID() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
