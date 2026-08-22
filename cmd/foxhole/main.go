// Command foxhole — CLI поверх контура Foxhole (этап M1).
//
// Контур хранится в каталоге данных (по умолчанию ~/.local/share/foxhole, переопределяется
// FOXHOLE_DIR): keystore.bin (обёрнутый DEK) + vault.dat (зашифрованные данные).
//
// Два пароля: пароль входа разблокирует контур; duress-пароль НЕОБРАТИМО уничтожает реальный
// контур (crypto-erase) и подменяет его пустым под тем же паролём. Ввод duress-пароля стирает
// данные без подтверждения — это защита от принуждения.
package main

import (
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/awnumar/memguard"
	"golang.org/x/term"

	"foxhole/internal/contour"
	"foxhole/internal/crypto"
	"foxhole/internal/nickgen"
	"foxhole/internal/otp"
	"foxhole/internal/pwgen"
	"foxhole/internal/vault"
)

var errWrongPassword = errors.New("неверный пароль")

func main() {
	memguard.CatchInterrupt()
	defer memguard.Purge()

	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	var err error
	switch os.Args[1] {
	case "init":
		err = cmdInit()
	case "add":
		err = cmdAdd()
	case "ls", "list":
		err = cmdList()
	case "get", "show":
		err = cmdGet(os.Args[2:])
	case "rm", "del", "delete":
		err = cmdDelete(os.Args[2:])
	case "rotate":
		err = cmdRotate(os.Args[2:])
	case "totp":
		err = cmdTOTP(os.Args[2:])
	case "gen":
		err = cmdGen(os.Args[2:])
	case "nick":
		err = cmdNick(os.Args[2:])
	case "due":
		err = cmdDue()
	case "passwd":
		err = cmdPasswd()
	case "set-duress":
		err = cmdSetDuress()
	case "decoy":
		err = cmdDecoy(os.Args[2:])
	case "backup":
		err = cmdBackup(os.Args[2:])
	case "help", "-h", "--help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "неизвестная команда: %s\n\n", os.Args[1])
		usage()
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintln(os.Stderr, "ошибка:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `foxhole — персональный зашифрованный контур (M1 CLI)

Использование:
  foxhole init               создать новый контур (пароль входа + duress-пароль)
  foxhole add                добавить доступ
  foxhole ls                 список доступов
  foxhole get <id|title>     показать доступ (с секретом)
  foxhole rm  <id|title>     удалить доступ
  foxhole rotate <id|title>  заменить секрет (старый уходит в историю)
  foxhole totp <id|title>    показать текущий код TOTP (2FA)
  foxhole gen [флаги]        сгенерировать секрет (diceware-фраза или строка) + энтропию
  foxhole nick [флаги]       сгенерировать никнеймы (офлайн; доступность НЕ проверяется)
  foxhole due                доступы с просроченной ротацией
  foxhole passwd             сменить пароль входа
  foxhole set-duress         сменить duress-пароль
  foxhole decoy <cmd>        подставной контур: enable | status | add | ls | rm <id>
  foxhole backup export <файл>   зашифрованный бэкап контура (.foxbak, отдельный пароль)
  foxhole backup restore <файл>  восстановить контур из бэкапа в пустой каталог

Каталог данных: $FOXHOLE_DIR или ~/.local/share/foxhole

ВНИМАНИЕ: бэкап + его пароль обходят duress (crypto-erase не достаёт офлайн-копию).
Храни файл офлайн. Onion-ключи в бэкап не входят.
`)
}

// --- пути ---

func dataDir() string {
	if d := os.Getenv("FOXHOLE_DIR"); d != "" {
		return d
	}
	if x := os.Getenv("XDG_DATA_HOME"); x != "" {
		return filepath.Join(x, "foxhole")
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".local", "share", "foxhole")
}

// --- команды ---

func cmdInit() error {
	c := contour.New(dataDir())
	if c.Exists() {
		return errors.New("контур уже инициализирован в " + dataDir())
	}

	fmt.Fprintln(os.Stderr, "Создание нового контура в", dataDir())
	login, err := readNewSecret("Пароль входа")
	if err != nil {
		return err
	}
	defer crypto.Zero(login)
	duress, err := readNewSecret("Duress-пароль (для уничтожения под принуждением)")
	if err != nil {
		return err
	}
	defer crypto.Zero(duress)

	if err := c.Init(login, duress); err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "Готово. Контур создан и зашифрован.")
	fmt.Fprintln(os.Stderr, "ВНИМАНИЕ: запомните оба пароля. Ввод duress-пароля сотрёт данные без подтверждения.")
	return nil
}

func cmdAdd() error {
	sess, err := openSession()
	if err != nil {
		return err
	}
	defer sess.Close()

	r, err := readRecordInteractive()
	if err != nil {
		return err
	}
	saved, err := sess.Vault().Add(r)
	if err != nil {
		return err
	}
	fmt.Printf("Добавлено: %s  (id %s)\n", saved.Title, saved.ID)
	return nil
}

// readRecordInteractive читает поля записи доступа из stdin. Общее для обычного сейфа (cmdAdd) и
// подставного (cmdDecoyAdd) — оба используют одинаковый ввод.
func readRecordInteractive() (vault.Record, error) {
	var r vault.Record
	r.Title = mustLine("Название: ")
	r.Type = vault.RecordType(orDefault(mustLine("Тип [password/ssh-key/api-token/note/totp] (password): "), "password"))
	r.Username = mustLine("Логин (опц.): ")
	r.Host = mustLine("Хост/URL (опц.): ")
	if tags := mustLine("Теги через запятую (опц.): "); tags != "" {
		for _, t := range strings.Split(tags, ",") {
			if t = strings.TrimSpace(t); t != "" {
				r.Tags = append(r.Tags, t)
			}
		}
	}
	r.Notes = mustLine("Заметки (опц.): ")
	if days := mustLine("Период ротации в днях, 0 = нет (0): "); days != "" {
		if n, convErr := strconv.Atoi(strings.TrimSpace(days)); convErr == nil {
			r.RotationPeriodDays = n
		}
	}
	sec, err := readSecret("Секрет: ")
	if err != nil {
		return vault.Record{}, err
	}
	r.Secret = string(sec)
	crypto.Zero(sec)
	if r.Type == vault.TypeTOTP {
		if err := normalizeTOTP(&r); err != nil {
			return vault.Record{}, err
		}
	}
	if r.RotationPeriodDays > 0 {
		r.LastRotatedAt = time.Now().UTC()
	}
	return r, nil
}

func cmdList() error {
	sess, err := openSession()
	if err != nil {
		return err
	}
	defer sess.Close()

	printRecordList(sess.Vault().List())
	return nil
}

// printRecordList печатает список записей. Общее для обычного и подставного сейфа.
func printRecordList(recs []vault.Record) {
	if len(recs) == 0 {
		fmt.Println("(пусто)")
		return
	}
	now := time.Now()
	for _, r := range recs {
		flag := ""
		if r.RotationOverdue(now) {
			flag = "  ⚠ ротация просрочена"
		}
		line := fmt.Sprintf("%s  %-28s [%s]", r.ID, r.Title, r.Type)
		if r.Username != "" {
			line += "  " + r.Username
		}
		fmt.Println(line + flag)
	}
}

func cmdGet(args []string) error {
	if len(args) < 1 {
		return errors.New("укажите id или название")
	}
	sess, err := openSession()
	if err != nil {
		return err
	}
	defer sess.Close()

	rec, _, ok := sess.Vault().Find(args[0])
	if !ok {
		return vault.ErrNotFound
	}
	fmt.Printf("Название:  %s\n", rec.Title)
	fmt.Printf("ID:        %s\n", rec.ID)
	fmt.Printf("Тип:       %s\n", rec.Type)
	if rec.Username != "" {
		fmt.Printf("Логин:     %s\n", rec.Username)
	}
	if rec.Host != "" {
		fmt.Printf("Хост:      %s\n", rec.Host)
	}
	if len(rec.Tags) > 0 {
		fmt.Printf("Теги:      %s\n", strings.Join(rec.Tags, ", "))
	}
	if rec.Notes != "" {
		fmt.Printf("Заметки:   %s\n", rec.Notes)
	}
	if due, ok := rec.NextRotationDue(); ok {
		fmt.Printf("Ротация:   каждые %d дн., следующая %s\n", rec.RotationPeriodDays, due.Format("2006-01-02"))
	}
	fmt.Printf("Секрет:    %s\n", rec.Secret)
	if len(rec.History) > 0 {
		fmt.Printf("История:   %d предыдущих версий\n", len(rec.History))
	}
	return nil
}

func cmdDelete(args []string) error {
	if len(args) < 1 {
		return errors.New("укажите id или название")
	}
	sess, err := openSession()
	if err != nil {
		return err
	}
	defer sess.Close()

	if err := sess.Vault().Delete(args[0]); err != nil {
		return err
	}
	fmt.Println("Удалено.")
	return nil
}

func cmdRotate(args []string) error {
	if len(args) < 1 {
		return errors.New("укажите id или название")
	}
	sess, err := openSession()
	if err != nil {
		return err
	}
	defer sess.Close()

	sec, err := readSecret("Новый секрет: ")
	if err != nil {
		return err
	}
	defer crypto.Zero(sec)
	if err := sess.Vault().Rotate(args[0], string(sec), time.Now()); err != nil {
		return err
	}
	fmt.Println("Секрет заменён, прежний сохранён в истории.")
	return nil
}

func cmdTOTP(args []string) error {
	if len(args) < 1 {
		return errors.New("укажите id или название")
	}
	sess, err := openSession()
	if err != nil {
		return err
	}
	defer sess.Close()

	rec, _, ok := sess.Vault().Find(args[0])
	if !ok {
		return vault.ErrNotFound
	}
	if rec.Type != vault.TypeTOTP {
		return fmt.Errorf("запись %q не типа totp (тип %s)", rec.Title, rec.Type)
	}
	k, err := otp.NewKey(rec.Secret, rec.TOTPAlgo, rec.TOTPDigits, rec.TOTPPeriod)
	if err != nil {
		return err
	}
	now := time.Now()
	fmt.Printf("%s  (действует ещё %d c)\n", k.Code(now), int(k.Remaining(now).Seconds()))
	return nil
}

// normalizeTOTP валидирует и нормализует TOTP-сид записи (otpauth://-URI или голый base32) в
// каноническое хранимое представление: base32-сид в Secret, параметры — по полям. Логин
// предзаполняется из otpauth-account, если пуст. Мусор → внятная ошибка (не паника).
func normalizeTOTP(r *vault.Record) error {
	k, err := otp.Parse(r.Secret)
	if err != nil {
		return fmt.Errorf("неверный TOTP-сид: %w", err)
	}
	r.Secret = otp.EncodeSecret(k.Secret)
	r.TOTPAlgo = k.Algo.String()
	r.TOTPDigits = k.Digits
	r.TOTPPeriod = k.Period
	if r.Username == "" && k.Account != "" {
		r.Username = k.Account
	}
	return nil
}

// cmdGen генерирует секрет офлайн через crypto/rand и печатает его в stdout, а оценку
// энтропии — в stderr (чтобы секрет чисто пайпился, а диагностика не смешивалась). По
// умолчанию — diceware-фраза; флаг --len N переключает на случайную строку. Ключ не
// открывается: команда не трогает контур. Секрет не логируется.
func cmdGen(args []string) error {
	fs := flag.NewFlagSet("gen", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	var (
		words       = fs.Int("words", pwgen.DefaultWords, "число слов diceware-фразы")
		length      = fs.Int("len", 0, "длина случайной строки; >0 включает режим строки вместо фразы")
		sep         = fs.String("sep", pwgen.DefaultSep, "разделитель слов в парольной фразе")
		lower       = fs.Bool("lower", true, "включать строчные буквы (режим строки)")
		upper       = fs.Bool("upper", true, "включать заглавные буквы (режим строки)")
		digits      = fs.Bool("digits", true, "включать цифры (режим строки)")
		symbols     = fs.Bool("symbols", true, "включать спецсимволы (режим строки)")
		noAmbiguous = fs.Bool("no-ambiguous", false, "исключать легко путаемые символы O0oIl1| (режим строки)")
	)
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr,
			"foxhole gen — сгенерировать секрет (офлайн, crypto/rand)\n\n"+
				"По умолчанию: diceware-фраза из %d слов. С флагом --len N — случайная строка.\n"+
				"Класс можно отключить формой --symbols=false.\n\nФлаги:\n",
			pwgen.DefaultWords)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil // -h/--help: usage уже напечатан
		}
		return err
	}

	var (
		secret  string
		entropy float64
		err     error
	)
	if *length > 0 {
		opts := pwgen.Options{
			Length: *length, Lower: *lower, Upper: *upper,
			Digits: *digits, Symbols: *symbols, NoAmbiguous: *noAmbiguous,
		}
		secret, err = pwgen.Random(opts)
		entropy = pwgen.RandomEntropy(opts)
	} else {
		secret, err = pwgen.Passphrase(*words, *sep)
		entropy = pwgen.PassphraseEntropy(*words)
	}
	if err != nil {
		return err
	}
	fmt.Println(secret)
	fmt.Fprintf(os.Stderr, "энтропия ≈ %.1f бит\n", entropy)
	return nil
}

// cmdNick генерирует батч никнеймов офлайн (crypto/rand, встроенные лексиконы).
// Не трогает контур. Занятость по сети НЕ проверяется — это офлайн-эвристика
// редкости (см. пакет nickgen). Ники печатаются в stdout, метаданные — в stderr.
func cmdNick(args []string) error {
	fs := flag.NewFlagSet("nick", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	var (
		count     = fs.Int("count", nickgen.DefaultCount, "число никнеймов в батче")
		style     = fs.String("style", "", "конкретный стиль (пусто = микс всех стилей)")
		length    = fs.Int("len", 0, "мягкий потолок длины ника (0 = без ограничения)")
		theme     = fs.String("theme", "", "тема для compound: nature/tech/myth/city/music/food")
		culture   = fs.String("culture", "", "культура имён: en/ru/intl (пусто = любая)")
		unique    = fs.Bool("unique", false, "смещать к уникальным (invented + больше энтропии)")
		realistic = fs.Bool("realistic", false, "смещать к реалистичным (name/compound)")
	)
	fs.Usage = func() {
		fmt.Fprint(os.Stderr,
			"foxhole nick — сгенерировать никнеймы (офлайн, crypto/rand)\n\n"+
				"Разностилевой батч: имена, составные слова, слово+число, выдуманные\n"+
				"произносимые, tech/hacker, эстетичные, gamer-leet, инициалы+слово.\n"+
				"ВНИМАНИЕ: доступность ников на сервисах НЕ проверяется (это офлайн-\n"+
				"эвристика редкости; сетевая проверка была бы утечкой намерений).\n\nФлаги:\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}

	level := nickgen.LevelBalanced
	switch {
	case *unique && *realistic:
		return errors.New("--unique и --realistic взаимоисключающи")
	case *unique:
		level = nickgen.LevelUnique
	case *realistic:
		level = nickgen.LevelRealistic
	}

	opts := nickgen.Options{
		Count: *count, Style: *style, Length: *length,
		Level: level, Theme: *theme, Culture: *culture,
	}
	cands, err := nickgen.Generate(opts, rand.Reader)
	if err != nil {
		return err
	}
	for _, c := range cands {
		fmt.Println(c.Nick)
		fmt.Fprintf(os.Stderr, "  ↳ %-14s ≈%4.0f бит  %s\n", c.Style, c.EntropyBits, c.RarityHint)
	}
	return nil
}

func cmdDue() error {
	sess, err := openSession()
	if err != nil {
		return err
	}
	defer sess.Close()

	due := sess.Vault().DueForRotation(time.Now())
	if len(due) == 0 {
		fmt.Println("Просроченных ротаций нет.")
		return nil
	}
	for _, r := range due {
		d, _ := r.NextRotationDue()
		fmt.Printf("⚠ %-28s срок был %s\n", r.Title, d.Format("2006-01-02"))
	}
	return nil
}

func cmdPasswd() error {
	sess, err := openSession()
	if err != nil {
		return err
	}
	defer sess.Close()

	newPw, err := readNewSecret("Новый пароль входа")
	if err != nil {
		return err
	}
	defer crypto.Zero(newPw)
	if err := sess.ChangeLoginPassword(newPw); err != nil {
		return err
	}
	fmt.Println("Пароль входа изменён.")
	return nil
}

func cmdSetDuress() error {
	sess, err := openSession()
	if err != nil {
		return err
	}
	defer sess.Close()

	newPw, err := readNewSecret("Новый duress-пароль")
	if err != nil {
		return err
	}
	defer crypto.Zero(newPw)
	if err := sess.SetDuressPassword(newPw); err != nil {
		return err
	}
	fmt.Println("Duress-пароль изменён.")
	return nil
}

// --- подставной (decoy) контур ---

// cmdDecoy диспетчеризует управление подставным контуром. Все подкоманды работают ТОЛЬКО из
// обычной (не-duress) сессии: вход выполняется паролём ВХОДА. Если на приглашение пароля ввести
// duress-пароль — сработает обычный duress (crypto-erase), и управление decoy будет отклонено.
func cmdDecoy(args []string) error {
	if len(args) < 1 {
		return errors.New("использование: foxhole decoy <enable|status|add|ls|rm> [аргументы]")
	}
	switch args[0] {
	case "enable":
		return cmdDecoyEnable()
	case "status":
		return cmdDecoyStatus()
	case "add":
		return cmdDecoyAdd()
	case "ls", "list":
		return cmdDecoyList()
	case "rm", "del", "delete":
		return cmdDecoyDelete(args[1:])
	default:
		return fmt.Errorf("неизвестная подкоманда decoy: %s (ожидалось enable|status|add|ls|rm)", args[0])
	}
}

// openNormalSession открывает сессию и отказывает, если она оказалась duress (управлять decoy из
// подставной сессии бессмысленно и запрещено). Реальные данные к этому моменту уже стёрты вводом
// duress-пароля — это осознанное поведение (duress всегда срабатывает на корректный duress-пароль).
func openNormalSession() (*contour.Session, error) {
	sess, err := openSession()
	if err != nil {
		return nil, err
	}
	if sess.IsDuress() {
		sess.Close()
		return nil, errors.New("это duress-сессия — управление decoy недоступно")
	}
	return sess, nil
}

func cmdDecoyEnable() error {
	sess, err := openNormalSession()
	if err != nil {
		return err
	}
	defer sess.Close()
	if sess.HasDecoy() {
		fmt.Fprintln(os.Stderr, "Decoy уже включён. Наполняйте его: foxhole decoy add")
		return nil
	}
	fmt.Fprintln(os.Stderr, strings.TrimSpace(`
Включение подставного контура: под duress откроется decoy вместо пустоты.
Введите ваш текущий duress-пароль — им будет связан decoy. Это НЕ вход: реальные данные не
трогаются, crypto-erase не запускается.`))
	duressPw, err := readSecret("Duress-пароль: ")
	if err != nil {
		return err
	}
	defer crypto.Zero(duressPw)
	if err := sess.EnableDecoy(duressPw); err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "Decoy включён. Наполните правдоподобными записями: foxhole decoy add")
	return nil
}

func cmdDecoyStatus() error {
	sess, err := openNormalSession()
	if err != nil {
		return err
	}
	defer sess.Close()
	if !sess.HasDecoy() {
		fmt.Println("Decoy: выключен (legacy-контур v1). Включить: foxhole decoy enable")
		return nil
	}
	dv, err := sess.OpenDecoy()
	if err != nil {
		return err
	}
	defer dv.Close()
	fmt.Printf("Decoy: включён. Записей в подставном сейфе: %d, ссылок: %d\n",
		len(dv.Vault().List()), len(dv.Links().List()))
	return nil
}

func cmdDecoyAdd() error {
	sess, err := openNormalSession()
	if err != nil {
		return err
	}
	defer sess.Close()
	dv, err := sess.OpenDecoy()
	if err != nil {
		return err
	}
	defer dv.Close()

	r, err := readRecordInteractive()
	if err != nil {
		return err
	}
	saved, err := dv.Vault().Add(r)
	if err != nil {
		return err
	}
	fmt.Printf("В подставной сейф добавлено: %s  (id %s)\n", saved.Title, saved.ID)
	return nil
}

func cmdDecoyList() error {
	sess, err := openNormalSession()
	if err != nil {
		return err
	}
	defer sess.Close()
	dv, err := sess.OpenDecoy()
	if err != nil {
		return err
	}
	defer dv.Close()
	printRecordList(dv.Vault().List())
	return nil
}

func cmdDecoyDelete(args []string) error {
	if len(args) < 1 {
		return errors.New("укажите id или название")
	}
	sess, err := openNormalSession()
	if err != nil {
		return err
	}
	defer sess.Close()
	dv, err := sess.OpenDecoy()
	if err != nil {
		return err
	}
	defer dv.Close()
	if err := dv.Vault().Delete(args[0]); err != nil {
		return err
	}
	fmt.Println("Удалено из подставного сейфа.")
	return nil
}

// --- бэкап/восстановление ---

// cmdBackup диспетчеризует подкоманды бэкапа: export <файл> / restore <файл>. Формат — один
// зашифрованный файл .foxbak под ОТДЕЛЬНЫМ backup-паролём (независим от входа/duress).
func cmdBackup(args []string) error {
	if len(args) < 2 {
		return errors.New("использование: foxhole backup <export|restore> <файл>")
	}
	sub, file := args[0], args[1]
	switch sub {
	case "export":
		return cmdBackupExport(file)
	case "restore":
		return cmdBackupRestore(file)
	default:
		return fmt.Errorf("неизвестная подкоманда backup: %s (ожидалось export|restore)", sub)
	}
}

// cmdBackupExport пишет зашифрованный бэкап активного контура. Осознанный opt-in: крупное
// предупреждение + типизированное подтверждение + отдельный backup-пароль.
func cmdBackupExport(file string) error {
	fmt.Fprintln(os.Stderr, strings.TrimSpace(`
⚠  ВНИМАНИЕ: бэкап ОБХОДИТ защиту от принуждения.
   Этот файл вместе с backup-паролём восстанавливает контур даже ПОСЛЕ duress-стирания —
   crypto-erase не достаёт офлайн-копию. Храни файл офлайн и защищай отдельным стойким паролём.
   Onion-ключи в бэкап НЕ входят (их разворачивает деплой отдельно).`))
	if mustLine("Продолжить? Напечатайте СОГЛАСЕН: ") != "СОГЛАСЕН" {
		return errors.New("экспорт отменён")
	}

	sess, err := openSession()
	if err != nil {
		return err
	}
	defer sess.Close()

	backupPw, err := readNewSecret("Backup-пароль (независим от входа и duress)")
	if err != nil {
		return err
	}
	defer crypto.Zero(backupPw)

	if err := sess.ExportBackup(file, backupPw); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Бэкап записан: %s\n", file)
	fmt.Fprintln(os.Stderr, "Храни офлайн. Потеря backup-пароля = потеря бэкапа (восстановление невозможно).")
	return nil
}

// cmdBackupRestore восстанавливает контур из бэкапа в ПУСТОЙ каталог данных. Запрашивает
// backup-пароль и НОВЫЕ пароли входа/duress (пароли в бэкап не входят — задаются заново).
func cmdBackupRestore(file string) error {
	c := contour.New(dataDir())
	if c.Exists() {
		return fmt.Errorf("контур уже инициализирован в %s — restore только в пустой FOXHOLE_DIR", dataDir())
	}
	fmt.Fprintf(os.Stderr, "Восстановление из %s в %s\n", file, dataDir())

	backupPw, err := readSecret("Backup-пароль: ")
	if err != nil {
		return err
	}
	defer crypto.Zero(backupPw)

	fmt.Fprintln(os.Stderr, "Задайте НОВЫЕ пароли для восстановленного контура (в бэкап они не входят).")
	newLogin, err := readNewSecret("Новый пароль входа")
	if err != nil {
		return err
	}
	defer crypto.Zero(newLogin)
	newDuress, err := readNewSecret("Новый duress-пароль")
	if err != nil {
		return err
	}
	defer crypto.Zero(newDuress)

	if err := c.Restore(file, backupPw, newLogin, newDuress); err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "Готово. Контур восстановлен и открывается новым паролём входа.")
	fmt.Fprintln(os.Stderr, "Onion-ключи в бэкап не входят — сетевую часть (hidden service) разверни отдельно (см. deploy/).")
	return nil
}

// --- разблокировка ---

// openSession запрашивает пароль и разблокирует контур. Duress обрабатывается прозрачно
// внутри contour (уничтожение + подменный пустой контур). На неверный пароль — пауза.
func openSession() (*contour.Session, error) {
	c := contour.New(dataDir())
	if !c.Exists() {
		return nil, errors.New("контур не инициализирован — выполните: foxhole init")
	}
	pw, err := readSecret("Пароль: ")
	if err != nil {
		return nil, err
	}
	sess, outcome, err := c.Unlock(pw)
	crypto.Zero(pw)
	if err != nil {
		return nil, err
	}
	if outcome == contour.Wrong {
		time.Sleep(1500 * time.Millisecond) // грубый анти-брут; stateful backoff — в демоне
		return nil, errWrongPassword
	}
	return sess, nil // Normal или Duress (подменный, выглядит как обычный)
}

// --- ввод ---

// readSecret читает секрет без эха (терминал) либо строку (не-терминал: пайп/тест).
func readSecret(prompt string) ([]byte, error) {
	fmt.Fprint(os.Stderr, prompt)
	fd := int(os.Stdin.Fd())
	if term.IsTerminal(fd) {
		b, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		return b, err
	}
	s, err := readRawLine()
	return []byte(s), err
}

// readNewSecret запрашивает секрет дважды и сверяет.
func readNewSecret(label string) ([]byte, error) {
	a, err := readSecret(label + ": ")
	if err != nil {
		return nil, err
	}
	b, err := readSecret(label + " (повтор): ")
	if err != nil {
		crypto.Zero(a)
		return nil, err
	}
	if string(a) != string(b) {
		crypto.Zero(a)
		crypto.Zero(b)
		return nil, errors.New("пароли не совпадают")
	}
	crypto.Zero(b)
	if len(a) == 0 {
		crypto.Zero(a)
		return nil, errors.New("пустой пароль не допускается")
	}
	return a, nil
}

func readLine(prompt string) (string, error) {
	fmt.Fprint(os.Stderr, prompt)
	return readRawLine()
}

// readRawLine читает строку из stdin побайтно (без буферизации наперёд — безопасно
// чередуется с term.ReadPassword и между собой).
func readRawLine() (string, error) {
	var sb []byte
	var one [1]byte
	for {
		n, err := os.Stdin.Read(one[:])
		if n > 0 {
			if one[0] == '\n' {
				break
			}
			if one[0] != '\r' {
				sb = append(sb, one[0])
			}
		}
		if err != nil {
			if len(sb) > 0 {
				break
			}
			return "", err
		}
	}
	return string(sb), nil
}

func mustLine(prompt string) string {
	s, _ := readLine(prompt)
	return strings.TrimSpace(s)
}

func orDefault(s, def string) string {
	if strings.TrimSpace(s) == "" {
		return def
	}
	return s
}
