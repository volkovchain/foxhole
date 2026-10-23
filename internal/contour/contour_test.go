package contour

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"foxhole/internal/crypto"
	"foxhole/internal/links"
	"foxhole/internal/vault"
)

var testParams = crypto.KDFParams{Time: 1, Memory: 8 * 1024, Threads: 1, KeyLen: 32}

func newContour(t *testing.T) *Contour {
	t.Helper()
	c := New(t.TempDir())
	c.Params = testParams
	return c
}

func TestExistsAndInit(t *testing.T) {
	c := newContour(t)
	if c.Exists() {
		t.Fatal("новый контур не должен существовать")
	}
	if err := c.Init([]byte("login"), []byte("duress")); err != nil {
		t.Fatal(err)
	}
	if !c.Exists() {
		t.Fatal("после Init контур должен существовать")
	}
	if err := c.Init([]byte("a"), []byte("b")); err != ErrAlreadyInitialized {
		t.Fatalf("повторный Init: err = %v", err)
	}
}

func TestValidateMasterPassword(t *testing.T) {
	if err := ValidateMasterPassword([]byte("short")); !errors.Is(err, ErrWeakPassword) {
		t.Fatalf("short password err=%v", err)
	}
	if err := ValidateMasterPassword([]byte("correct horse battery staple")); err != nil {
		t.Fatalf("strong passphrase rejected: %v", err)
	}
	if err := ValidateMasterPassword(make([]byte, maxMasterPasswordBytes+1)); err == nil {
		t.Fatal("oversized password accepted")
	}

	c := New(t.TempDir())
	if err := c.Init([]byte("short"), []byte("another short")); !errors.Is(err, ErrWeakPassword) {
		t.Fatalf("production Init weak password err=%v", err)
	}
	if c.Exists() {
		t.Fatal("weak password published a keystore")
	}
}

func TestUnlockRejectsOversizedPasswordBeforeKDF(t *testing.T) {
	c := newContour(t)
	if err := c.Init([]byte("login"), []byte("duress")); err != nil {
		t.Fatal(err)
	}
	if _, outcome, err := c.Unlock(make([]byte, maxMasterPasswordBytes+1)); err == nil || outcome != Wrong {
		t.Fatalf("oversized unlock: outcome=%v err=%v", outcome, err)
	}
}

func TestInitFailureDoesNotPublishKeystore(t *testing.T) {
	c := newContour(t)
	// Каталог на месте chat.dat заставляет публикацию второго data-файла упасть.
	if err := os.Mkdir(filepath.Join(c.Dir, "chat.dat"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := c.Init([]byte("login"), []byte("duress")); err == nil {
		t.Fatal("Init должен упасть при невозможности опубликовать chat.dat")
	}
	if c.Exists() {
		t.Fatal("неполный Init не должен публиковать keystore commit marker")
	}
	if err := os.Remove(filepath.Join(c.Dir, "chat.dat")); err != nil {
		t.Fatal(err)
	}
	if err := c.Init([]byte("login"), []byte("duress")); err != nil {
		t.Fatalf("повторный Init после устранения причины: %v", err)
	}
}

func TestUnlockNormalAndWrong(t *testing.T) {
	c := newContour(t)
	if err := c.Init([]byte("login"), []byte("duress")); err != nil {
		t.Fatal(err)
	}

	sess, outcome, err := c.Unlock([]byte("login"))
	if err != nil || outcome != Normal {
		t.Fatalf("Unlock(login): outcome=%v err=%v", outcome, err)
	}
	if sess.IsDuress() {
		t.Fatal("нормальная сессия помечена как duress")
	}
	if _, err := sess.Vault().Add(vault.Record{Title: "X", Secret: "s"}); err != nil {
		t.Fatal(err)
	}
	sess.Close()

	if _, outcome, _ := c.Unlock([]byte("nope")); outcome != Wrong {
		t.Fatalf("Unlock(nope): outcome=%v", outcome)
	}
}

func TestUnlockDuressReincarnates(t *testing.T) {
	c := newContour(t)
	if err := c.Init([]byte("login"), []byte("duress")); err != nil {
		t.Fatal(err)
	}
	// положим реальные данные
	s, _, err := c.Unlock([]byte("login"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Vault().Add(vault.Record{Title: "Secret", Secret: "top"}); err != nil {
		t.Fatal(err)
	}
	s.Close()

	// duress: уничтожение + реинкарнация пустого
	ds, outcome, err := c.Unlock([]byte("duress"))
	if err != nil || outcome != Duress {
		t.Fatalf("Unlock(duress): outcome=%v err=%v", outcome, err)
	}
	if !ds.IsDuress() {
		t.Fatal("duress-сессия не помечена")
	}
	if n := len(ds.Vault().List()); n != 0 {
		t.Fatalf("подменный сейф не пуст: %d записей", n)
	}
	ds.Close()

	// исходный пароль входа больше не работает (реальный контур уничтожен)
	if _, outcome, _ := c.Unlock([]byte("login")); outcome != Wrong {
		t.Fatalf("после duress старый login: outcome=%v, want Wrong", outcome)
	}
	// duress-пароль теперь открывает подменный контур как обычный вход
	again, outcome, err := c.Unlock([]byte("duress"))
	if err != nil || outcome != Normal {
		t.Fatalf("повторный вход duress-паролём: outcome=%v err=%v", outcome, err)
	}
	again.Close()
}

func TestInitCreatesLinks(t *testing.T) {
	c := newContour(t)
	if err := c.Init([]byte("login"), []byte("duress")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(c.Dir, "links.dat")); err != nil {
		t.Fatalf("Init не создал links.dat: %v", err)
	}
	s, _, err := c.Unlock([]byte("login"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Links().Add(links.Link{Title: "Onion", URL: "https://x.onion"}); err != nil {
		t.Fatal(err)
	}
	s.Close()

	// ссылка персистит между сессиями
	s2, _, err := c.Unlock([]byte("login"))
	if err != nil {
		t.Fatal(err)
	}
	if n := len(s2.Links().List()); n != 1 {
		t.Fatalf("после повторного входа ссылок = %d, ожидалась 1", n)
	}
	s2.Close()
}

// TestUnlockMigratesLinks: контур без links.dat (созданный до появления раздела) открывается
// без ошибок — OpenOrCreate создаёт пустое хранилище.
func TestUnlockMigratesLinks(t *testing.T) {
	c := newContour(t)
	if err := c.Init([]byte("login"), []byte("duress")); err != nil {
		t.Fatal(err)
	}
	// эмулируем старый контур: удаляем links.dat
	if err := os.Remove(filepath.Join(c.Dir, "links.dat")); err != nil {
		t.Fatal(err)
	}
	s, outcome, err := c.Unlock([]byte("login"))
	if err != nil || outcome != Normal {
		t.Fatalf("Unlock старого контура: outcome=%v err=%v", outcome, err)
	}
	if n := len(s.Links().List()); n != 0 {
		t.Fatalf("мигрированное хранилище не пусто: %d", n)
	}
	s.Close()
	if _, err := os.Stat(filepath.Join(c.Dir, "links.dat")); err != nil {
		t.Fatalf("links.dat не восстановлен при миграции: %v", err)
	}
}

// TestDuressErasesLinks — негативный тест anti-coercion: duress-вход обязан уничтожить links.dat
// вместе с сейфом и чатом. Если забыть SecureDelete(linksPath) — ссылки переживут crypto-erase.
func TestDuressErasesLinks(t *testing.T) {
	c := newContour(t)
	if err := c.Init([]byte("login"), []byte("duress")); err != nil {
		t.Fatal(err)
	}
	// положим реальную ссылку
	s, _, err := c.Unlock([]byte("login"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Links().Add(links.Link{Title: "Secret bookmark", URL: "https://secret.onion"}); err != nil {
		t.Fatal(err)
	}
	s.Close()

	// снимок зашифрованного блоба до duress
	linksFile := filepath.Join(c.Dir, "links.dat")
	before, err := os.ReadFile(linksFile)
	if err != nil {
		t.Fatal(err)
	}

	// duress: реальный контур уничтожается, links реинкарнируется пустым
	ds, outcome, err := c.Unlock([]byte("duress"))
	if err != nil || outcome != Duress {
		t.Fatalf("Unlock(duress): outcome=%v err=%v", outcome, err)
	}
	if n := len(ds.Links().List()); n != 0 {
		t.Fatalf("подменные ссылки не пусты: %d записей", n)
	}
	ds.Close()

	// новый links.dat не должен совпадать со старым блобом (старый DEK уничтожен)
	after, err := os.ReadFile(linksFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) == string(after) {
		t.Fatal("links.dat не перезаписан под duress — ссылки пережили crypto-erase")
	}
	// старый пароль входа больше не открывает реальные ссылки (реальный контур уничтожен)
	if _, outcome, _ := c.Unlock([]byte("login")); outcome != Wrong {
		t.Fatalf("после duress старый login: outcome=%v, want Wrong", outcome)
	}
}

func TestChangeLoginPasswordViaSession(t *testing.T) {
	c := newContour(t)
	if err := c.Init([]byte("old"), []byte("duress")); err != nil {
		t.Fatal(err)
	}
	s, _, err := c.Unlock([]byte("old"))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ChangeLoginPassword([]byte("new")); err != nil {
		t.Fatal(err)
	}
	s.Close()

	if _, outcome, _ := c.Unlock([]byte("old")); outcome != Wrong {
		t.Fatal("старый пароль всё ещё работает")
	}
	s2, outcome, err := c.Unlock([]byte("new"))
	if err != nil || outcome != Normal {
		t.Fatalf("новый пароль: outcome=%v err=%v", outcome, err)
	}
	s2.Close()
}
