package contour

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"foxhole/internal/crypto"
)

// sectionFiles — файлы данных контура, включаемые в бэкап. Имя секции в архиве совпадает с
// базовым именем файла в каталоге контура. wallet.dat входит: сид/ключи горячих кошельков —
// это средства, и их бэкап защищает от потери денег при сбое диска. ОСОЗНАННЫЙ КОМПРОМИСС:
// как и весь .foxbak, такой бэкап + его пароль ОБХОДЯТ duress (доступ к монетам мимо
// crypto-erase) — см. docs/02-threat-model.md §5.2, docs/04 §7. Onion-ключи и torrc сюда
// НАМЕРЕННО не входят: они управляются деплоем и ещё чувствительнее.
var sectionFiles = []string{"vault.dat", "chat.dat", "links.dat", "wallet.dat"}

// ExportBackup пишет зашифрованный бэкап `.foxbak` контура в path под ОТДЕЛЬНЫМ backup-паролём.
// Требует активной сессии (живой DEK). В бэкап попадают DEK и блобы данных ДОСЛОВНО (уже
// ciphertext под DEK) — метод их не расшифровывает, никакого plaintext на диск не пишет.
// Отказывает, если path уже существует (не затирать чужой файл). Пишет атомарно (0600).
//
// ВНИМАНИЕ (осознанный компромисс): такой файл + его пароль ОБХОДЯТ duress — crypto-erase не
// достаёт офлайн-копию. Владелец обязан хранить его офлайн и защищать отдельно. Предупреждение
// показывает вызывающий (CLI). Гарантия консистентности блобов — на вызывающем: в CLI фонового
// писателя нет; демон/web обязаны звать это под сессионным локом (как withSession).
func (s *Session) ExportBackup(path string, backupPw []byte) error {
	if s == nil || s.dek == nil {
		return errors.New("contour: нет активной сессии для экспорта")
	}
	if _, err := os.Stat(path); err == nil {
		return fmt.Errorf("contour: файл уже существует, не затираю: %s", path)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	var secs []crypto.Section
	for _, name := range sectionFiles {
		blob, err := os.ReadFile(filepath.Join(s.c.Dir, name))
		if errors.Is(err, os.ErrNotExist) {
			continue // раздел мог не существовать (старый контур) — пропускаем
		}
		if err != nil {
			return err
		}
		secs = append(secs, crypto.Section{Name: name, Blob: blob})
	}

	out, err := crypto.ExportBackup(s.dek.Bytes(), secs, backupPw, s.c.Params)
	if err != nil {
		return err
	}
	return crypto.WriteFileAtomic(path, out, 0o600)
}

// Restore восстанавливает контур из бэкапа `.foxbak` в ПУСТОЙ/новый каталог c.Dir. Отказывает,
// если контур уже инициализирован (ErrAlreadyInitialized) — живой контур неприкосновенен.
// Восстанавливаются DEK и блобы данных; владелец задаёт НОВЫЕ пароли входа и duress, которыми
// заново оборачивается DEK (пароли в бэкап не входят — см. docs/04 §7). Неверный backup-пароль
// или повреждение файла → ошибка, на диск ничего не пишется. По завершении делает self-check:
// новый пароль входа открывает восстановленный контур.
//
// Onion-ключи/torrc в бэкапе отсутствуют — сетевую часть (hidden service) разворачивает деплой.
func (c *Contour) Restore(path string, backupPw, newLogin, newDuress []byte) error {
	if c.Exists() {
		return ErrAlreadyInitialized // не затираем живой контур
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	dek, secs, err := crypto.ImportBackup(data, backupPw)
	if err != nil {
		return err // неверный пароль / повреждение / подмена — fail closed
	}
	defer crypto.Zero(dek)

	// Валидация имён секций ДО любой записи: только известные файлы контура, без traversal.
	for _, sec := range secs {
		if !allowedSection(sec.Name) {
			return fmt.Errorf("contour: недопустимая секция в бэкапе: %q", sec.Name)
		}
	}

	if err := os.MkdirAll(c.Dir, 0o700); err != nil {
		return err
	}
	// С этого момента возможна частичная запись. При любом сбое (ошибка диска, провал self-check на
	// несогласованном бэкапе) откатываем созданные файлы, иначе c.Exists()==true заблокировал бы
	// повторную попытку — пользователь застрял бы с полу-восстановленным контуром.
	if err := c.writeRestored(dek, secs, newLogin, newDuress); err != nil {
		c.removeContourFiles()
		return err
	}
	return nil
}

// writeRestored пишет keystore вокруг восстановленного DEK и блобы секций, затем делает
// self-check: новый пароль входа реально открывает контур. Вызывается только из Restore под
// откатом removeContourFiles.
func (c *Contour) writeRestored(dek []byte, secs []crypto.Section, newLogin, newDuress []byte) error {
	// keystore, оборачивающий восстановленный DEK новыми паролями (генерирует свежую соль).
	if _, err := crypto.CreateWithDEK(c.keystorePath(), newLogin, newDuress, dek, c.Params); err != nil {
		return err
	}
	// Блобы данных дословно (0600). Отсутствующие разделы допустимы — Unlock их до-создаст пустыми.
	for _, sec := range secs {
		if err := crypto.WriteFileAtomic(filepath.Join(c.Dir, sec.Name), sec.Blob, 0o600); err != nil {
			return err
		}
	}
	// Self-check: восстановленный контур реально открывается новым паролём входа (и DEK подходит к
	// блобам — vault/chat/links расшифровываются).
	sess, outcome, err := c.Unlock(newLogin)
	if err != nil || outcome != Normal {
		return fmt.Errorf("contour: проверка после восстановления не прошла (outcome=%v): %w", outcome, err)
	}
	sess.Close()
	return nil
}

// removeContourFiles убирает файлы контура (keystore + известные разделы) для отката неудачного
// restore. Каталог не трогаем: он мог существовать до нас, а пустой каталог безвреден (Exists()
// смотрит на keystore.bin).
func (c *Contour) removeContourFiles() {
	_ = os.Remove(c.keystorePath())
	for _, name := range sectionFiles {
		_ = os.Remove(filepath.Join(c.Dir, name))
	}
}

// allowedSection пропускает только известные файлы данных контура и отвергает любые попытки
// path-traversal (разделители/`..`). Экспорт производит лишь имена из sectionFiles, но крафтнутый
// `.foxbak` мог бы содержать произвольное имя — эта проверка не даёт записать файл вне каталога.
func allowedSection(name string) bool {
	if name == "" || name != filepath.Base(name) ||
		strings.ContainsRune(name, '/') || strings.ContainsRune(name, filepath.Separator) {
		return false
	}
	return slices.Contains(sectionFiles, name)
}
