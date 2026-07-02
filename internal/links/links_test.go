package links

import (
	"bytes"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"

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

func tmpLinks(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "links.dat")
}

func TestAddFindList(t *testing.T) {
	s, err := Create(tmpLinks(t), newDEK(t))
	if err != nil {
		t.Fatal(err)
	}
	l, err := s.Add(Link{Title: "SecureDrop", URL: "https://example.onion", Tags: []string{"news"}})
	if err != nil {
		t.Fatal(err)
	}
	if l.ID == "" {
		t.Fatal("ID не присвоен")
	}
	if l.CreatedAt.IsZero() || l.UpdatedAt.IsZero() {
		t.Fatal("метки времени не проставлены")
	}
	if got, _, ok := s.Find("SecureDrop"); !ok || got.URL != "https://example.onion" {
		t.Fatalf("Find by title: ok=%v", ok)
	}
	if got, _, ok := s.Find(l.ID); !ok || got.Title != "SecureDrop" {
		t.Fatalf("Find by id: ok=%v", ok)
	}
	if len(s.List()) != 1 {
		t.Fatalf("List len = %d", len(s.List()))
	}
}

func TestValidURL(t *testing.T) {
	cases := []struct {
		raw  string
		want bool
	}{
		{"https://example.com", true},
		{"http://foo.bar/path?q=1", true},
		{"https://abcdef1234567890.onion", true},
		{"  https://example.com  ", true}, // обрезка пробелов
		{"xmpp:user@domain", true},
		{"javascript:alert(1)", false},
		{"data:text/html,evil", false},
		{"file:///etc/passwd", false},
		{"ftp://host/x", false},
		{"", false},
		{"   ", false},
		{"https://", false},  // http(s) без host
		{"not a url", false}, // без схемы
	}
	for _, c := range cases {
		got, ok := ValidURL(c.raw)
		if ok != c.want {
			t.Errorf("ValidURL(%q) ok=%v, want %v", c.raw, ok, c.want)
		}
		if ok && got == "" {
			t.Errorf("ValidURL(%q) ok, но нормализованное значение пусто", c.raw)
		}
	}
}

func TestAllTags(t *testing.T) {
	s, _ := Create(tmpLinks(t), newDEK(t))
	s.Add(Link{Title: "A", URL: "https://a", Tags: []string{"Work", "cloud"}})
	s.Add(Link{Title: "B", URL: "https://b", Tags: []string{"work", "  ", "personal"}}) // дубль регистра + пустой
	s.Add(Link{Title: "C", URL: "https://c"})                                           // без тегов

	tags := s.AllTags()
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
	s, _ := Create(tmpLinks(t), newDEK(t))
	s.Add(Link{Title: "GitHub", URL: "https://github.com", Tags: []string{"work", "git"}})
	s.Add(Link{Title: "AWS Console", URL: "https://console.aws.amazon.com", Tags: []string{"work", "cloud"}, Notes: "прод-аккаунт"})
	s.Add(Link{Title: "Личный блог", URL: "https://blog.me", Tags: []string{"personal"}})

	cases := []struct {
		name       string
		query, tag string
		wantTitles []string
	}{
		{"всё", "", "", []string{"AWS Console", "GitHub", "Личный блог"}},
		{"тег work", "", "work", []string{"AWS Console", "GitHub"}},
		{"тег регистронезависим", "", "WORK", []string{"AWS Console", "GitHub"}},
		{"тег personal", "", "personal", []string{"Личный блог"}},
		{"запрос по названию", "git", "", []string{"GitHub"}},
		{"запрос по URL", "aws.amazon", "", []string{"AWS Console"}},
		{"запрос по заметке", "прод", "", []string{"AWS Console"}},
		{"запрос по тегу как тексту", "clou", "", []string{"AWS Console"}},
		{"запрос + тег (AND)", "console", "work", []string{"AWS Console"}},
		{"запрос + тег без пересечения", "github", "cloud", nil},
		{"ничего не найдено", "несуществующее", "", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := s.Filter(c.query, c.tag)
			if len(got) != len(c.wantTitles) {
				t.Fatalf("Filter(%q,%q) дал %d, ожидалось %d (%v)", c.query, c.tag, len(got), len(c.wantTitles), titles(got))
			}
			for i, title := range c.wantTitles {
				if got[i].Title != title {
					t.Fatalf("Filter(%q,%q)[%d] = %q, ожидалось %q", c.query, c.tag, i, got[i].Title, title)
				}
			}
		})
	}
}

func TestUpdate(t *testing.T) {
	s, _ := Create(tmpLinks(t), newDEK(t))
	l, _ := s.Add(Link{Title: "Old", URL: "https://old"})
	l.Title = "New"
	l.URL = "https://new"
	if err := s.Update(l); err != nil {
		t.Fatal(err)
	}
	got, _, ok := s.Find(l.ID)
	if !ok || got.Title != "New" || got.URL != "https://new" {
		t.Fatalf("Update не применён: %+v", got)
	}
	if !got.CreatedAt.Equal(l.CreatedAt) {
		t.Fatal("CreatedAt изменился при Update")
	}
	if err := s.Update(Link{ID: "nonexistent"}); err != ErrNotFound {
		t.Fatalf("Update несуществующего: err = %v", err)
	}
}

func TestDelete(t *testing.T) {
	s, _ := Create(tmpLinks(t), newDEK(t))
	l, _ := s.Add(Link{Title: "Temp", URL: "https://temp"})
	if err := s.Delete(l.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := s.Find(l.ID); ok {
		t.Fatal("ссылка не удалена")
	}
	if err := s.Delete("nonexistent"); err != ErrNotFound {
		t.Fatalf("Delete несуществующего: err = %v", err)
	}
}

func TestPersistRoundTrip(t *testing.T) {
	path := tmpLinks(t)
	dek := newDEK(t)
	s, err := Create(path, dek)
	if err != nil {
		t.Fatal(err)
	}
	s.Add(Link{Title: "A", URL: "https://a"})
	s.Add(Link{Title: "B", URL: "https://b"})

	s2, err := Open(path, dek)
	if err != nil {
		t.Fatal(err)
	}
	if len(s2.Links) != 2 {
		t.Fatalf("после Open ссылок = %d", len(s2.Links))
	}
}

func TestWrongDEKFailsOpen(t *testing.T) {
	path := tmpLinks(t)
	s, err := Create(path, newDEK(t))
	if err != nil {
		t.Fatal(err)
	}
	s.Add(Link{Title: "X", URL: "https://x"})
	if _, err := Open(path, newDEK(t)); err != crypto.ErrDecrypt {
		t.Fatalf("Open с чужим DEK: err = %v, want ErrDecrypt", err)
	}
}

// TestAtRestNoPlaintext проверяет, что содержимое ссылок не лежит на диске открытым текстом.
func TestAtRestNoPlaintext(t *testing.T) {
	path := tmpLinks(t)
	s, err := Create(path, newDEK(t))
	if err != nil {
		t.Fatal(err)
	}
	const marker = "supersecret-onion-abcdef.onion"
	s.Add(Link{Title: "Sensitive", URL: "https://" + marker, Notes: "не должно утечь"})

	blob, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(blob, []byte(marker)) {
		t.Fatal("URL найден на диске открытым текстом — links.dat не зашифрован")
	}
	if bytes.Contains(blob, []byte("не должно утечь")) {
		t.Fatal("заметка найдена на диске открытым текстом")
	}
}

func TestOpenOrCreateMigrates(t *testing.T) {
	path := tmpLinks(t)
	dek := newDEK(t)
	// файла ещё нет — OpenOrCreate должен создать пустое хранилище (миграция старого контура)
	s, err := OpenOrCreate(path, dek)
	if err != nil {
		t.Fatalf("OpenOrCreate на несуществующем файле: %v", err)
	}
	if len(s.List()) != 0 {
		t.Fatalf("новое хранилище не пусто: %d", len(s.List()))
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("links.dat не создан: %v", err)
	}
	// повторный OpenOrCreate открывает уже существующий
	s.Add(Link{Title: "A", URL: "https://a"})
	s2, err := OpenOrCreate(path, dek)
	if err != nil {
		t.Fatal(err)
	}
	if len(s2.List()) != 1 {
		t.Fatalf("повторный OpenOrCreate: ссылок = %d", len(s2.List()))
	}
}

func titles(ls []Link) []string {
	out := make([]string, len(ls))
	for i, l := range ls {
		out[i] = l.Title
	}
	return out
}
