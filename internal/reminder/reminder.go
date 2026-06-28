// Package reminder формирует напоминания о ротации доступов из записей сейфа: выбирает
// просроченные и «скоро-просроченные» записи и собирает минимальное, не содержащее секретов
// тело сообщения.
//
// Логика здесь чистая (без сети, хранилища и времени-из-окружения): на вход — записи и момент
// now, на выход — отобранные элементы и готовая строка. Доставку (локально в чат-стор «себе»
// и/или по XMPP на собственный JID) выполняет вызывающий — internal/web. Тело намеренно
// содержит только названия записей: ни секретов, ни логинов, ни хостов (см. docs/02 — приватность).
package reminder

import (
	"sort"
	"strconv"
	"strings"
	"time"

	"foxhole/internal/vault"
)

// Item — запись, требующая ротации, для строки напоминания.
type Item struct {
	ID      string
	Title   string
	Overdue bool // true — срок уже прошёл; false — наступит в пределах окна предупреждения
	Days    int  // дней просрочки (при Overdue) либо дней до срока; всегда >= 0
}

// Select возвращает записи, ротация которых просрочена или наступит в пределах lead от now,
// отсортированные по дате следующей ротации (самые просроченные/ближайшие — первыми). Записи
// без настроенной ротации игнорируются.
func Select(records []vault.Record, now time.Time, lead time.Duration) []Item {
	cutoff := now.Add(lead)
	type entry struct {
		rec vault.Record
		due time.Time
	}
	var due []entry
	for _, r := range records {
		d, ok := r.NextRotationDue()
		if !ok || d.After(cutoff) {
			continue
		}
		due = append(due, entry{rec: r, due: d})
	}
	sort.Slice(due, func(i, j int) bool { return due[i].due.Before(due[j].due) })

	items := make([]Item, 0, len(due))
	for _, e := range due {
		it := Item{ID: e.rec.ID, Title: e.rec.Title}
		if e.due.After(now) {
			// До срока — округляем ВВЕРХ: «через 1 день» для всего, что наступит в пределах суток
			// (а не «сегодня», что путало бы с уже наступившими).
			it.Days = ceilDays(e.due.Sub(now))
		} else {
			// Просрочка — усечение ВНИЗ: «просрочено на N дней» = не меньше N полных суток.
			it.Overdue = true
			it.Days = floorDays(now.Sub(e.due))
		}
		items = append(items, it)
	}
	return items
}

// Format собирает минимальное тело напоминания из отобранных записей (только названия, без
// секретов). Возвращает пустую строку, если items пуст.
func Format(items []Item) string {
	if len(items) == 0 {
		return ""
	}
	var overdue, soon []string
	for _, it := range items {
		if it.Overdue {
			overdue = append(overdue, label(it))
		} else {
			soon = append(soon, label(it))
		}
	}
	var b strings.Builder
	b.WriteString("🔑 Напоминание о ротации доступов")
	if len(overdue) > 0 {
		b.WriteString("\nПросрочено: ")
		b.WriteString(strings.Join(overdue, ", "))
	}
	if len(soon) > 0 {
		b.WriteString("\nСкоро: ")
		b.WriteString(strings.Join(soon, ", "))
	}
	return b.String()
}

// label форматирует одну запись: «Название» + срок.
func label(it Item) string {
	name := "«" + it.Title + "»"
	switch {
	case it.Days <= 0:
		return name + " (сегодня)"
	case it.Overdue:
		return name + " (просрочено на " + days(it.Days) + ")"
	default:
		return name + " (через " + days(it.Days) + ")"
	}
}

// floorDays переводит длительность в целое число полных суток (усечение вниз, не меньше нуля).
func floorDays(d time.Duration) int {
	n := int(d / (24 * time.Hour))
	if n < 0 {
		return 0
	}
	return n
}

// ceilDays переводит положительную длительность в число суток с округлением вверх (минимум 1).
func ceilDays(d time.Duration) int {
	const day = 24 * time.Hour
	n := int(d / day)
	if d%day != 0 {
		n++
	}
	if n < 1 {
		return 1
	}
	return n
}

// days склоняет «день/дня/дней» по числу (русская грамматика).
func days(n int) string {
	unit := "дней"
	switch tens := n % 100; {
	case tens >= 11 && tens <= 14:
		unit = "дней"
	default:
		switch n % 10 {
		case 1:
			unit = "день"
		case 2, 3, 4:
			unit = "дня"
		}
	}
	return strconv.Itoa(n) + " " + unit
}
