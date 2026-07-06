package contour

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	"foxhole/internal/chat"
	"foxhole/internal/crypto"
	"foxhole/internal/links"
	"foxhole/internal/vault"
)

// TestBackupRestoreRoundTrip — приёмочный сценарий: наполнить все три раздела, экспортировать,
// восстановить в чистый каталог под новыми паролями, убедиться, что данные целы.
func TestBackupRestoreRoundTrip(t *testing.T) {
	src := newContour(t)
	if err := src.Init([]byte("login"), []byte("duress")); err != nil {
		t.Fatal(err)
	}
	s, _, err := src.Unlock([]byte("login"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Vault().Add(vault.Record{Title: "GitHub", Secret: "hunter2"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Links().Add(links.Link{Title: "Onion", URL: "https://x.onion"}); err != nil {
		t.Fatal(err)
	}
	acc, err := s.Chat().AddAccount(chat.Account{JID: "me@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Chat().AppendOutgoing(acc.ID, "peer@example.com", "hello", time.Time{}); err != nil {
		t.Fatal(err)
	}

	backupFile := filepath.Join(t.TempDir(), "contour.foxbak")
	if err := s.ExportBackup(backupFile, []byte("backup-pw")); err != nil {
		t.Fatal(err)
	}
	s.Close()

	dst := New(t.TempDir())
	dst.Params = testParams
	if err := dst.Restore(backupFile, []byte("backup-pw"), []byte("new-login"), []byte("new-duress")); err != nil {
		t.Fatal(err)
	}

	rs, outcome, err := dst.Unlock([]byte("new-login"))
	if err != nil || outcome != Normal {
		t.Fatalf("Unlock после restore: outcome=%v err=%v", outcome, err)
	}
	defer rs.Close()

	if recs := rs.Vault().List(); len(recs) != 1 || recs[0].Title != "GitHub" || recs[0].Secret != "hunter2" {
		t.Fatalf("сейф не восстановлен: %+v", recs)
	}
	if lnks := rs.Links().List(); len(lnks) != 1 || lnks[0].Title != "Onion" {
		t.Fatalf("ссылки не восстановлены: %+v", lnks)
	}
	if msgs := rs.Chat().Thread(acc.ID, "peer@example.com"); len(msgs) != 1 || msgs[0].Body != "hello" {
		t.Fatalf("чат не восстановлен: %+v", msgs)
	}
}

// TestRestoreRefusesLiveContour — restore обязан отказать поверх инициализированного контура и
// не тронуть его данные (иначе restore превращается в вектор уничтожения).
func TestRestoreRefusesLiveContour(t *testing.T) {
	src := newContour(t)
	if err := src.Init([]byte("login"), []byte("duress")); err != nil {
		t.Fatal(err)
	}
	s, _, err := src.Unlock([]byte("login"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Vault().Add(vault.Record{Title: "keep", Secret: "x"}); err != nil {
		t.Fatal(err)
	}
	backupFile := filepath.Join(t.TempDir(), "c.foxbak")
	if err := s.ExportBackup(backupFile, []byte("bpw")); err != nil {
		t.Fatal(err)
	}
	s.Close()

	live := newContour(t)
	if err := live.Init([]byte("live-login"), []byte("live-duress")); err != nil {
		t.Fatal(err)
	}
	ksBefore, _ := os.ReadFile(live.keystorePath())
	if err := live.Restore(backupFile, []byte("bpw"), []byte("a"), []byte("b")); err != ErrAlreadyInitialized {
		t.Fatalf("restore поверх живого контура: err = %v, want ErrAlreadyInitialized", err)
	}
	ksAfter, _ := os.ReadFile(live.keystorePath())
	if !bytes.Equal(ksBefore, ksAfter) {
		t.Fatal("restore изменил keystore живого контура")
	}
	ls, outcome, err := live.Unlock([]byte("live-login"))
	if err != nil || outcome != Normal {
		t.Fatalf("живой контур после отказа restore: outcome=%v err=%v", outcome, err)
	}
	ls.Close()
}

// TestRestoreWrongBackupPassword — неверный backup-пароль не восстанавливает и не пишет на диск.
func TestRestoreWrongBackupPassword(t *testing.T) {
	src := newContour(t)
	if err := src.Init([]byte("login"), []byte("duress")); err != nil {
		t.Fatal(err)
	}
	s, _, err := src.Unlock([]byte("login"))
	if err != nil {
		t.Fatal(err)
	}
	backupFile := filepath.Join(t.TempDir(), "c.foxbak")
	if err := s.ExportBackup(backupFile, []byte("right")); err != nil {
		t.Fatal(err)
	}
	s.Close()

	dst := New(t.TempDir())
	dst.Params = testParams
	if err := dst.Restore(backupFile, []byte("wrong"), []byte("nl"), []byte("nd")); err != crypto.ErrDecrypt {
		t.Fatalf("неверный backup-пароль: err = %v, want ErrDecrypt", err)
	}
	if dst.Exists() {
		t.Fatal("после неудачного restore контур не должен существовать")
	}
}

// TestRestoredPasswordsIndependent — восстановленный контур живёт под НОВЫМИ паролями: старые
// пароли источника не работают, а новый duress по-прежнему делает crypto-erase.
func TestRestoredPasswordsIndependent(t *testing.T) {
	src := newContour(t)
	if err := src.Init([]byte("old-login"), []byte("old-duress")); err != nil {
		t.Fatal(err)
	}
	s, _, err := src.Unlock([]byte("old-login"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Vault().Add(vault.Record{Title: "secret", Secret: "top"}); err != nil {
		t.Fatal(err)
	}
	backupFile := filepath.Join(t.TempDir(), "c.foxbak")
	if err := s.ExportBackup(backupFile, []byte("bpw")); err != nil {
		t.Fatal(err)
	}
	s.Close()

	dst := New(t.TempDir())
	dst.Params = testParams
	if err := dst.Restore(backupFile, []byte("bpw"), []byte("new-login"), []byte("new-duress")); err != nil {
		t.Fatal(err)
	}

	if _, outcome, _ := dst.Unlock([]byte("old-login")); outcome != Wrong {
		t.Fatalf("старый login открыл восстановленный контур: %v", outcome)
	}
	ds, outcome, err := dst.Unlock([]byte("new-duress"))
	if err != nil || outcome != Duress {
		t.Fatalf("new-duress: outcome=%v err=%v", outcome, err)
	}
	if n := len(ds.Vault().List()); n != 0 {
		t.Fatalf("после duress сейф не пуст: %d", n)
	}
	ds.Close()
	if _, outcome, _ := dst.Unlock([]byte("new-login")); outcome != Wrong {
		t.Fatalf("после duress new-login: outcome=%v, want Wrong (данные уничтожены)", outcome)
	}
}

// TestBackupSurvivesDuress кодирует ОСОЗНАННЫЙ компромисс (docs/04 §7, docs/02 §5.2): бэкап под
// отдельным паролём переживает duress crypto-erase источника — DEK лежит в офлайн-копии, которую
// crypto-erase не достаёт. Это цена за защиту от потери данных, а не баг: тест фиксирует
// поведение явно, чтобы никто не «чинил» его, не понимая компромисса.
func TestBackupSurvivesDuress(t *testing.T) {
	src := newContour(t)
	if err := src.Init([]byte("login"), []byte("duress")); err != nil {
		t.Fatal(err)
	}
	s, _, err := src.Unlock([]byte("login"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Vault().Add(vault.Record{Title: "survives", Secret: "value"}); err != nil {
		t.Fatal(err)
	}
	backupFile := filepath.Join(t.TempDir(), "c.foxbak")
	if err := s.ExportBackup(backupFile, []byte("bpw")); err != nil {
		t.Fatal(err)
	}
	s.Close()

	// Источник уничтожается под принуждением.
	ds, outcome, err := src.Unlock([]byte("duress"))
	if err != nil || outcome != Duress {
		t.Fatalf("duress источника: outcome=%v err=%v", outcome, err)
	}
	ds.Close()

	// Офлайн-бэкап по-прежнему восстанавливается.
	dst := New(t.TempDir())
	dst.Params = testParams
	if err := dst.Restore(backupFile, []byte("bpw"), []byte("nl"), []byte("nd")); err != nil {
		t.Fatalf("бэкап не восстановился после duress источника: %v", err)
	}
	rs, _, err := dst.Unlock([]byte("nl"))
	if err != nil {
		t.Fatal(err)
	}
	defer rs.Close()
	if recs := rs.Vault().List(); len(recs) != 1 || recs[0].Secret != "value" {
		t.Fatalf("данные не восстановлены из пережившего duress бэкапа: %+v", recs)
	}
}

// TestExportRefusesOverwrite — экспорт не затирает уже существующий файл.
func TestExportRefusesOverwrite(t *testing.T) {
	src := newContour(t)
	if err := src.Init([]byte("login"), []byte("duress")); err != nil {
		t.Fatal(err)
	}
	s, _, err := src.Unlock([]byte("login"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	f := filepath.Join(t.TempDir(), "exists.foxbak")
	if err := os.WriteFile(f, []byte("preexisting"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.ExportBackup(f, []byte("bpw")); err == nil {
		t.Fatal("export затёр существующий файл")
	}
	if b, _ := os.ReadFile(f); string(b) != "preexisting" {
		t.Fatal("существующий файл изменён")
	}
}

// TestRestoreCleansUpOnFailure — если restore падает ПОСЛЕ начала записи (здесь: self-check не
// проходит, т.к. в крафтнутом бэкапе DEK не подходит к блобу vault.dat), созданные файлы должны
// быть откачены — иначе c.Exists()==true заблокирует повторную попытку.
func TestRestoreCleansUpOnFailure(t *testing.T) {
	dek := bytes.Repeat([]byte{0x22}, 32)
	secs := []crypto.Section{{Name: "vault.dat", Blob: bytes.Repeat([]byte("x"), 64)}}
	blob, err := crypto.ExportBackup(dek, secs, []byte("bpw"), testParams)
	if err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(t.TempDir(), "mismatch.foxbak")
	if err := os.WriteFile(f, blob, 0o600); err != nil {
		t.Fatal(err)
	}

	dst := New(t.TempDir())
	dst.Params = testParams
	if err := dst.Restore(f, []byte("bpw"), []byte("nl"), []byte("nd")); err == nil {
		t.Fatal("restore несогласованного бэкапа должен упасть на self-check")
	}
	if dst.Exists() {
		t.Fatal("после неудачного restore остался контур — откат не сработал")
	}
	if _, err := os.Stat(dst.keystorePath()); !os.IsNotExist(err) {
		t.Fatalf("keystore не убран после отката: %v", err)
	}
}

// TestBackupExcludesDecoy — бэкап (Модель 1, MVP) НЕ несёт подставной контур: экспортируются
// только реальные разделы. После restore контур — без decoy (v1); decoy включается заново.
// Осознанное ограничение (docs/04 §7): перенос decoy в .foxbak — отдельный follow-up. Тест
// фиксирует поведение явно, чтобы decoy случайно не «протёк» в офлайн-копию.
func TestBackupExcludesDecoy(t *testing.T) {
	src := newContour(t)
	if err := src.Init([]byte("login"), []byte("duress")); err != nil {
		t.Fatal(err)
	}
	s, _, err := src.Unlock([]byte("login"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Vault().Add(vault.Record{Title: "RealGitHub", Secret: "real"}); err != nil {
		t.Fatal(err)
	}
	s.Close()
	seedDecoy(t, src, []byte("login"), vault.Record{Title: "DecoyNetflix", Secret: "fake"})

	s2, _, err := src.Unlock([]byte("login"))
	if err != nil {
		t.Fatal(err)
	}
	backupFile := filepath.Join(t.TempDir(), "c.foxbak")
	if err := s2.ExportBackup(backupFile, []byte("bpw")); err != nil {
		t.Fatal(err)
	}
	s2.Close()

	// В самом .foxbak — только реальные секции, никаких decoy-*/decoy.key.
	data, err := os.ReadFile(backupFile)
	if err != nil {
		t.Fatal(err)
	}
	_, secs, err := crypto.ImportBackup(data, []byte("bpw"))
	if err != nil {
		t.Fatal(err)
	}
	for _, sec := range secs {
		switch sec.Name {
		case "vault.dat", "chat.dat", "links.dat", "wallet.dat": // ок — реальные разделы
		default:
			t.Fatalf("бэкап содержит неожиданную секцию (утечка decoy?): %q", sec.Name)
		}
	}

	// restore → контур с реальными данными и БЕЗ decoy.
	dst := New(t.TempDir())
	dst.Params = testParams
	if err := dst.Restore(backupFile, []byte("bpw"), []byte("nl"), []byte("nd")); err != nil {
		t.Fatal(err)
	}
	rs, outcome, err := dst.Unlock([]byte("nl"))
	if err != nil || outcome != Normal {
		t.Fatalf("Unlock после restore: outcome=%v err=%v", outcome, err)
	}
	defer rs.Close()
	if recs := rs.Vault().List(); len(recs) != 1 || recs[0].Title != "RealGitHub" {
		t.Fatalf("реальные данные не восстановлены: %+v", recs)
	}
	if rs.HasDecoy() {
		t.Fatal("восстановленный контур не должен иметь decoy (v1)")
	}
	if _, err := rs.OpenDecoy(); err != ErrNoDecoy {
		t.Fatalf("OpenDecoy после restore: err=%v, want ErrNoDecoy", err)
	}
	// decoy включается заново на восстановленном контуре.
	if err := rs.EnableDecoy([]byte("nd2")); err != nil {
		t.Fatalf("повторное включение decoy после restore: %v", err)
	}
	if !rs.HasDecoy() {
		t.Fatal("после EnableDecoy восстановленный контур должен стать v2")
	}
}

// TestRestoreRejectsBadSectionName — крафтнутый бэкап с traversal-именем секции отвергается, и
// на диск ничего не пишется (path-traversal defense).
func TestRestoreRejectsBadSectionName(t *testing.T) {
	dek := bytes.Repeat([]byte{0x11}, 32)
	bad := []crypto.Section{{Name: "../evil", Blob: []byte("x")}}
	blob, err := crypto.ExportBackup(dek, bad, []byte("bpw"), testParams)
	if err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(t.TempDir(), "bad.foxbak")
	if err := os.WriteFile(f, blob, 0o600); err != nil {
		t.Fatal(err)
	}

	dst := New(t.TempDir())
	dst.Params = testParams
	if err := dst.Restore(f, []byte("bpw"), []byte("nl"), []byte("nd")); err == nil {
		t.Fatal("restore принял недопустимое имя секции")
	}
	if dst.Exists() {
		t.Fatal("контур создан несмотря на недопустимую секцию")
	}
}
