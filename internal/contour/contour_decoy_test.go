package contour

import (
	"os"
	"testing"

	"foxhole/internal/crypto"
	"foxhole/internal/links"
	"foxhole/internal/vault"
)

// initLegacyV1 создаёт контур СТАРОГО формата v1 (без decoy) в обход Init — эмулирует контур,
// созданный до появления подставного контура, для тестов миграции/legacy-путей.
func initLegacyV1(t *testing.T, c *Contour, login, duress []byte) {
	t.Helper()
	if err := os.MkdirAll(c.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	_, dek, err := crypto.Create(c.keystorePath(), login, duress, c.Params)
	if err != nil {
		t.Fatal(err)
	}
	defer crypto.Zero(dek)
	if err := c.createRealBlobs(dek); err != nil {
		t.Fatal(err)
	}
}

func seedDecoy(t *testing.T, c *Contour, login []byte, rec vault.Record) {
	t.Helper()
	s, outcome, err := c.Unlock(login)
	if err != nil || outcome != Normal {
		t.Fatalf("seedDecoy Unlock(login): outcome=%v err=%v", outcome, err)
	}
	defer s.Close()
	dv, err := s.OpenDecoy()
	if err != nil {
		t.Fatalf("OpenDecoy: %v", err)
	}
	defer dv.Close()
	if _, err := dv.Vault().Add(rec); err != nil {
		t.Fatalf("decoy Vault().Add: %v", err)
	}
}

// TestInitEnablesDecoy: свежий Init создаёт v2-контур с включённым (пустым) decoy.
func TestInitEnablesDecoy(t *testing.T) {
	c := newContour(t)
	if err := c.Init([]byte("login"), []byte("duress")); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{c.decoyVaultPath(), c.decoyChatPath(), c.decoyLinksPath(), c.decoyKeyPath()} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("Init не создал %s: %v", p, err)
		}
	}
	s, _, err := c.Unlock([]byte("login"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if !s.HasDecoy() {
		t.Fatal("после Init ожидался включённый decoy (v2)")
	}
}

// TestDecoySeedVisibleUnderDuress — ядро Модели 1: засеянный decoy виден под duress, а реальные
// данные при этом уничтожены.
func TestDecoySeedVisibleUnderDuress(t *testing.T) {
	c := newContour(t)
	if err := c.Init([]byte("login"), []byte("duress")); err != nil {
		t.Fatal(err)
	}

	// Реальная запись в настоящий сейф.
	s, _, err := c.Unlock([]byte("login"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Vault().Add(vault.Record{Title: "РЕАЛЬНЫЙ", Secret: "top-secret"}); err != nil {
		t.Fatal(err)
	}
	s.Close()

	// Засеваем правдоподобный decoy.
	seedDecoy(t, c, []byte("login"), vault.Record{Title: "Netflix", Secret: "fake-pass-123"})

	// duress: реальное уничтожается, открывается ЗАСеянный decoy (не пустой!).
	ds, outcome, err := c.Unlock([]byte("duress"))
	if err != nil || outcome != Duress {
		t.Fatalf("Unlock(duress): outcome=%v err=%v", outcome, err)
	}
	defer ds.Close()
	recs := ds.Vault().List()
	if len(recs) != 1 || recs[0].Title != "Netflix" {
		t.Fatalf("под duress ожидался decoy [Netflix], получено %+v", recs)
	}
	// Реального секрета в подставном сейфе нет.
	for _, r := range recs {
		if r.Title == "РЕАЛЬНЫЙ" || r.Secret == "top-secret" {
			t.Fatal("реальный секрет утёк в подставной контур")
		}
	}

	// Реальный контур уничтожен: исходный пароль входа больше не работает.
	if _, outcome, _ := c.Unlock([]byte("login")); outcome != Wrong {
		t.Fatalf("после duress старый login: outcome=%v, want Wrong", outcome)
	}
}

func TestReincarnationRecoversAfterCrashMidErase(t *testing.T) {
	c := newContour(t)
	login, duress := []byte("login"), []byte("duress")
	if err := c.Init(login, duress); err != nil {
		t.Fatal(err)
	}
	seedDecoy(t, c, login, vault.Record{Title: "Decoy", Secret: "plausible"})

	ks, err := crypto.Load(c.keystorePath())
	if err != nil {
		t.Fatal(err)
	}
	res, decoyDEK := ks.Unlock(duress)
	if res != crypto.Duress || decoyDEK == nil {
		t.Fatalf("duress slot: res=%v", res)
	}
	defer crypto.Zero(decoyDEK)
	if err := c.prepareReincarnation(duress, decoyDEK); err != nil {
		t.Fatal(err)
	}
	// Имитируем сбой после начала уничтожения, но до публикации decoy.
	if err := crypto.SecureDelete(c.keystorePath()); err != nil {
		t.Fatal(err)
	}
	if err := crypto.SecureDelete(c.vaultPath()); err != nil {
		t.Fatal(err)
	}

	s, outcome, err := c.Unlock(duress)
	if err != nil || outcome != Normal {
		t.Fatalf("recovery unlock: outcome=%v err=%v", outcome, err)
	}
	defer s.Close()
	records := s.Vault().List()
	if len(records) != 1 || records[0].Title != "Decoy" {
		t.Fatalf("recovered records=%+v", records)
	}
	for _, p := range []string{c.reincarnationMarkerPath(), c.reincarnationKeystorePath()} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("recovery artifact remains: %s err=%v", p, err)
		}
	}
}

// TestDuressCleansDecoyArtifacts: после duress на диске не остаётся decoy-* файлов и держателя —
// раскладка неотличима от обычного одиночного контура.
func TestDuressCleansDecoyArtifacts(t *testing.T) {
	c := newContour(t)
	if err := c.Init([]byte("login"), []byte("duress")); err != nil {
		t.Fatal(err)
	}
	seedDecoy(t, c, []byte("login"), vault.Record{Title: "Gmail", Secret: "p"})

	ds, outcome, err := c.Unlock([]byte("duress"))
	if err != nil || outcome != Duress {
		t.Fatalf("Unlock(duress): outcome=%v err=%v", outcome, err)
	}
	ds.Close()

	for _, p := range []string{c.decoyVaultPath(), c.decoyChatPath(), c.decoyLinksPath(), c.decoyKeyPath()} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("после duress остался decoy-артефакт %s (err=%v)", p, err)
		}
	}
	// Реальные имена присутствуют (это продвинутый decoy).
	for _, p := range []string{c.keystorePath(), c.vaultPath(), c.chatPath(), c.linksPath()} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("после duress отсутствует %s: %v", p, err)
		}
	}
}

// TestOpenDecoyRejectedInDuressSession: из duress-сессии управление decoy запрещено.
func TestOpenDecoyRejectedInDuressSession(t *testing.T) {
	c := newContour(t)
	if err := c.Init([]byte("login"), []byte("duress")); err != nil {
		t.Fatal(err)
	}
	ds, outcome, err := c.Unlock([]byte("duress"))
	if err != nil || outcome != Duress {
		t.Fatalf("Unlock(duress): outcome=%v err=%v", outcome, err)
	}
	defer ds.Close()
	if !ds.IsDuress() {
		t.Fatal("сессия должна быть duress")
	}
	if _, err := ds.OpenDecoy(); err != ErrDecoyInDuress {
		t.Fatalf("OpenDecoy в duress: err=%v, want ErrDecoyInDuress", err)
	}
	if err := ds.EnableDecoy([]byte("x")); err != ErrDecoyInDuress {
		t.Fatalf("EnableDecoy в duress: err=%v, want ErrDecoyInDuress", err)
	}
}

// TestSeededDecoyPersistsAcrossSessions: правки decoy сохраняются между обычными сессиями.
func TestSeededDecoyPersistsAcrossSessions(t *testing.T) {
	c := newContour(t)
	if err := c.Init([]byte("login"), []byte("duress")); err != nil {
		t.Fatal(err)
	}
	seedDecoy(t, c, []byte("login"), vault.Record{Title: "Bank", Secret: "1234"})

	s, _, err := c.Unlock([]byte("login"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	dv, err := s.OpenDecoy()
	if err != nil {
		t.Fatal(err)
	}
	defer dv.Close()
	recs := dv.Vault().List()
	if len(recs) != 1 || recs[0].Title != "Bank" {
		t.Fatalf("decoy не сохранился между сессиями: %+v", recs)
	}
	// Реальный сейф при этом пуст (decoy изолирован от реального).
	if n := len(s.Vault().List()); n != 0 {
		t.Fatalf("decoy-запись просочилась в реальный сейф: %d", n)
	}
}

// TestEnableDecoyMigratesLegacyV1: контур v1 (без decoy) → EnableDecoy делает его v2; под duress
// открывается засеянный decoy.
func TestEnableDecoyMigratesLegacyV1(t *testing.T) {
	c := newContour(t)
	initLegacyV1(t, c, []byte("login"), []byte("duress"))

	// До включения: v1, duress делает empty-erase.
	s, _, err := c.Unlock([]byte("login"))
	if err != nil {
		t.Fatal(err)
	}
	if s.HasDecoy() {
		t.Fatal("legacy-контур не должен иметь decoy до EnableDecoy")
	}
	if _, err := s.OpenDecoy(); err != ErrNoDecoy {
		t.Fatalf("OpenDecoy до включения: err=%v, want ErrNoDecoy", err)
	}
	if err := s.EnableDecoy([]byte("duress")); err != nil {
		t.Fatalf("EnableDecoy: %v", err)
	}
	if !s.HasDecoy() {
		t.Fatal("после EnableDecoy ожидался v2")
	}
	// Наполняем decoy.
	dv, err := s.OpenDecoy()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dv.Vault().Add(vault.Record{Title: "iCloud", Secret: "fake"}); err != nil {
		t.Fatal(err)
	}
	dv.Close()
	s.Close()

	// duress теперь открывает засеянный decoy.
	ds, outcome, err := c.Unlock([]byte("duress"))
	if err != nil || outcome != Duress {
		t.Fatalf("Unlock(duress) после enable: outcome=%v err=%v", outcome, err)
	}
	defer ds.Close()
	recs := ds.Vault().List()
	if len(recs) != 1 || recs[0].Title != "iCloud" {
		t.Fatalf("под duress ожидался decoy [iCloud], получено %+v", recs)
	}
}

// TestEnableDecoyRejects: повторное включение и совпадение duress с паролём входа.
func TestEnableDecoyRejects(t *testing.T) {
	c := newContour(t)
	if err := c.Init([]byte("login"), []byte("duress")); err != nil {
		t.Fatal(err)
	}
	s, _, err := c.Unlock([]byte("login"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.EnableDecoy([]byte("x")); err != ErrDecoyExists {
		t.Fatalf("повторный EnableDecoy: err=%v, want ErrDecoyExists", err)
	}

	// На legacy-контуре EnableDecoy с duress == login должен отвергаться.
	c2 := newContour(t)
	initLegacyV1(t, c2, []byte("login"), []byte("duress"))
	s2, _, err := c2.Unlock([]byte("login"))
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if err := s2.EnableDecoy([]byte("login")); err != crypto.ErrSamePassword {
		t.Fatalf("EnableDecoy(login==duress): err=%v, want ErrSamePassword", err)
	}
	// И не оставил артефактов (откат).
	if _, err := os.Stat(c2.decoyKeyPath()); !os.IsNotExist(err) {
		t.Fatalf("после отката EnableDecoy остался decoy.key: %v", err)
	}
	if s2.HasDecoy() {
		t.Fatal("после отката контур не должен быть v2")
	}
}

// TestSetDuressPasswordPreservesDecoy: смена duress-пароля не осиротляет засеянный decoy.
func TestSetDuressPasswordPreservesDecoy(t *testing.T) {
	c := newContour(t)
	if err := c.Init([]byte("login"), []byte("duress-old")); err != nil {
		t.Fatal(err)
	}
	seedDecoy(t, c, []byte("login"), vault.Record{Title: "Steam", Secret: "s"})

	s, _, err := c.Unlock([]byte("login"))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetDuressPassword([]byte("duress-new")); err != nil {
		t.Fatal(err)
	}
	s.Close()

	// Старый duress больше не срабатывает.
	if _, outcome, _ := c.Unlock([]byte("duress-old")); outcome != Wrong {
		t.Fatalf("старый duress: outcome=%v, want Wrong", outcome)
	}
	// Новый duress открывает ТОТ ЖЕ засеянный decoy.
	ds, outcome, err := c.Unlock([]byte("duress-new"))
	if err != nil || outcome != Duress {
		t.Fatalf("новый duress: outcome=%v err=%v", outcome, err)
	}
	defer ds.Close()
	recs := ds.Vault().List()
	if len(recs) != 1 || recs[0].Title != "Steam" {
		t.Fatalf("decoy потерян при смене duress-пароля: %+v", recs)
	}
}

// TestLegacyV1DuressEmptyErase: на v1-контуре (без decoy) duress по-прежнему реинкарнирует ПУСТОЙ
// контур (историческое поведение сохранено).
func TestLegacyV1DuressEmptyErase(t *testing.T) {
	c := newContour(t)
	initLegacyV1(t, c, []byte("login"), []byte("duress"))
	s, _, err := c.Unlock([]byte("login"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Vault().Add(vault.Record{Title: "real", Secret: "x"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Links().Add(links.Link{Title: "l", URL: "https://x.onion"}); err != nil {
		t.Fatal(err)
	}
	s.Close()

	ds, outcome, err := c.Unlock([]byte("duress"))
	if err != nil || outcome != Duress {
		t.Fatalf("Unlock(duress): outcome=%v err=%v", outcome, err)
	}
	defer ds.Close()
	if n := len(ds.Vault().List()); n != 0 {
		t.Fatalf("v1 duress: подменный сейф не пуст: %d", n)
	}
	if ds.HasDecoy() {
		t.Fatal("v1 duress реинкарнация не должна быть v2")
	}
	if _, outcome, _ := c.Unlock([]byte("login")); outcome != Wrong {
		t.Fatalf("после v1 duress старый login: outcome=%v, want Wrong", outcome)
	}
}
