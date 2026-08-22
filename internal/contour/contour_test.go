package contour

import (
	"os"
	"path/filepath"
	"testing"

	"foxhole/internal/crypto"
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
