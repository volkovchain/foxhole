package vault

import (
	"bytes"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
	"time"

	"foxhole/internal/crypto"
)

func newDEK(t *testing.T) []byte {
	t.Helper()
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	return k
}

func tmpVault(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "vault.dat")
}

func TestAddGetList(t *testing.T) {
	v, err := Create(tmpVault(t), newDEK(t))
	if err != nil {
		t.Fatal(err)
	}
	r, err := v.Add(Record{Title: "GitHub", Type: TypePassword, Username: "neo", Secret: "s3cr3t"})
	if err != nil {
		t.Fatal(err)
	}
	if r.ID == "" {
		t.Fatal("ID не присвоен")
	}
	if got, _, ok := v.Find("GitHub"); !ok || got.Secret != "s3cr3t" {
		t.Fatalf("Find by title: ok=%v", ok)
	}
	if got, _, ok := v.Find(r.ID); !ok || got.Username != "neo" {
		t.Fatalf("Find by id: ok=%v", ok)
	}
	if len(v.List()) != 1 {
		t.Fatalf("List len = %d", len(v.List()))
	}
}

func TestLegacyMigrationAndCrossSchemaRejection(t *testing.T) {
	key, path := newDEK(t), tmpVault(t)
	legacy, err := crypto.Encrypt(key, []byte(`{"records":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, legacy, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path, key); err != nil {
		t.Fatalf("legacy migration failed: %v", err)
	}
	migrated, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(migrated, []byte("FHD1:vault-v1:")) {
		t.Fatal("legacy vault was not migrated to a domain envelope")
	}

	cross, err := crypto.Encrypt(key, []byte(`{"accounts":[],"messages":[],"reads":{}}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, cross, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path, key); err == nil {
		t.Fatal("legacy chat schema was accepted as a vault")
	}
}

func TestAllTags(t *testing.T) {
	v, _ := Create(tmpVault(t), newDEK(t))
	v.Add(Record{Title: "A", Secret: "x", Tags: []string{"Work", "cloud"}})
	v.Add(Record{Title: "B", Secret: "x", Tags: []string{"work", "  ", "personal"}}) // дубль регистра + пустой
	v.Add(Record{Title: "C", Secret: "x"})                                           // без тегов

	tags := v.AllTags()
	// уникальные без учёта регистра, отсортированы: cloud, personal, Work (первое написание)
	want := []string{"cloud", "personal", "Work"}
	if len(tags) != len(want) {
		t.Fatalf("AllTags = %v, ожидалось %v", tags, want)
	}
	for i := range want {
		if tags[i] != want[i] {
			t.Fatalf("AllTags[%d] = %q, ожидалось %q (%v)", i, tags[i], want[i], tags)
		}
	}
}

func TestFilter(t *testing.T) {
	v, _ := Create(tmpVault(t), newDEK(t))
	v.Add(Record{Title: "GitHub", Username: "neo", Host: "github.com", Secret: "ghsecret", Tags: []string{"work", "git"}})
	v.Add(Record{Title: "AWS", Username: "admin", Secret: "awssecret", Tags: []string{"work", "cloud"}, Notes: "прод-аккаунт"})
	v.Add(Record{Title: "Личная почта", Username: "me", Secret: "mailsecret", Tags: []string{"personal"}})

	cases := []struct {
		name       string
		query, tag string
		wantTitles []string
	}{
		{"всё", "", "", []string{"AWS", "GitHub", "Личная почта"}}, // сортировка по названию
		{"тег work", "", "work", []string{"AWS", "GitHub"}},
		{"тег регистронезависим", "", "WORK", []string{"AWS", "GitHub"}},
		{"тег personal", "", "personal", []string{"Личная почта"}},
		{"запрос по названию", "git", "", []string{"GitHub"}},
		{"запрос по хосту", "github.com", "", []string{"GitHub"}},
		{"запрос по логину", "admin", "", []string{"AWS"}},
		{"запрос по заметке", "прод", "", []string{"AWS"}},
		{"запрос по тегу как тексту", "clou", "", []string{"AWS"}},
		{"запрос + тег (AND)", "aws", "work", []string{"AWS"}},
		{"запрос + тег без пересечения", "github", "cloud", nil},
		{"ничего не найдено", "несуществующее", "", nil},
		{"секрет НЕ ищется", "awssecret", "", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := v.Filter(c.query, c.tag)
			if len(got) != len(c.wantTitles) {
				t.Fatalf("Filter(%q,%q) дал %d записей, ожидалось %d (%v)", c.query, c.tag, len(got), len(c.wantTitles), titles(got))
			}
			for i, title := range c.wantTitles {
				if got[i].Title != title {
					t.Fatalf("Filter(%q,%q)[%d] = %q, ожидалось %q", c.query, c.tag, i, got[i].Title, title)
				}
			}
		})
	}
}

func TestPersistRoundTrip(t *testing.T) {
	path := tmpVault(t)
	dek := newDEK(t)
	v, err := Create(path, dek)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Add(Record{Title: "A", Secret: "aaa"}); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Add(Record{Title: "B", Secret: "bbb"}); err != nil {
		t.Fatal(err)
	}

	v2, err := Open(path, dek)
	if err != nil {
		t.Fatal(err)
	}
	if len(v2.Records) != 2 {
		t.Fatalf("после Open записей = %d", len(v2.Records))
	}
}

func TestWrongDEKFailsOpen(t *testing.T) {
	path := tmpVault(t)
	v, err := Create(path, newDEK(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Add(Record{Title: "X", Secret: "x"}); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path, newDEK(t)); err != crypto.ErrDecrypt {
		t.Fatalf("Open с чужим DEK: err = %v, want ErrDecrypt", err)
	}
}

func TestRotateArchivesHistory(t *testing.T) {
	v, err := Create(tmpVault(t), newDEK(t))
	if err != nil {
		t.Fatal(err)
	}
	r, _ := v.Add(Record{Title: "DB", Secret: "old-pw"})
	now := time.Now()
	if err := v.Rotate(r.ID, "new-pw", now); err != nil {
		t.Fatal(err)
	}
	got, _, _ := v.Find(r.ID)
	if got.Secret != "new-pw" {
		t.Fatalf("secret = %q", got.Secret)
	}
	if len(got.History) != 1 || got.History[0].Secret != "old-pw" {
		t.Fatalf("история не сохранена: %+v", got.History)
	}
	if got.LastRotatedAt.IsZero() {
		t.Fatal("LastRotatedAt не обновлён")
	}
}

func TestDueForRotation(t *testing.T) {
	v, err := Create(tmpVault(t), newDEK(t))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	// просрочена: ротация 30 дн., последняя 40 дн. назад
	overdue, _ := v.Add(Record{Title: "Overdue", Secret: "s", RotationPeriodDays: 30})
	o, idx, _ := v.Find(overdue.ID)
	_ = o
	v.Records[idx].LastRotatedAt = now.AddDate(0, 0, -40)
	// свежая: ротация 30 дн., последняя вчера
	fresh, _ := v.Add(Record{Title: "Fresh", Secret: "s", RotationPeriodDays: 30})
	f, fidx, _ := v.Find(fresh.ID)
	_ = f
	v.Records[fidx].LastRotatedAt = now.AddDate(0, 0, -1)
	// без ротации
	v.Add(Record{Title: "NoRotation", Secret: "s"})

	due := v.DueForRotation(now)
	if len(due) != 1 || due[0].Title != "Overdue" {
		t.Fatalf("due = %v", titles(due))
	}
}

func TestDelete(t *testing.T) {
	v, err := Create(tmpVault(t), newDEK(t))
	if err != nil {
		t.Fatal(err)
	}
	r, _ := v.Add(Record{Title: "Temp", Secret: "s"})
	if err := v.Delete(r.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := v.Find(r.ID); ok {
		t.Fatal("запись не удалена")
	}
	if err := v.Delete("nonexistent"); err != ErrNotFound {
		t.Fatalf("Delete несуществующего: err = %v", err)
	}
}

func TestFailedSaveDoesNotMutateInMemoryOrDisk(t *testing.T) {
	path := tmpVault(t)
	dek := newDEK(t)
	v, err := Create(path, dek)
	if err != nil {
		t.Fatal(err)
	}
	original, err := v.Add(Record{Title: "Stable", Secret: "old"})
	if err != nil {
		t.Fatal(err)
	}

	v.path = filepath.Join(t.TempDir(), "missing", "vault.dat")
	if err := v.Rotate(original.ID, "new", time.Now()); err == nil {
		t.Fatal("Rotate при недоступном пути должен вернуть ошибку")
	}
	got, _, ok := v.Find(original.ID)
	if !ok || got.Secret != "old" || len(got.History) != 0 {
		t.Fatalf("память изменилась после failed save: %+v", got)
	}

	persisted, err := Open(path, dek)
	if err != nil {
		t.Fatal(err)
	}
	disk, _, ok := persisted.Find(original.ID)
	if !ok || disk.Secret != "old" {
		t.Fatalf("диск изменился после failed save: %+v", disk)
	}
}

func titles(rs []Record) []string {
	out := make([]string, len(rs))
	for i, r := range rs {
		out[i] = r.Title
	}
	return out
}
