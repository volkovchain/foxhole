package reminder

import (
	"strings"
	"testing"
	"time"

	"foxhole/internal/vault"
)

var now = time.Date(2026, 6, 28, 12, 0, 0, 0, time.UTC)

// rec строит запись с настроенной ротацией: срок = lastRotated + periodDays.
func rec(id, title string, lastRotated time.Time, periodDays int) vault.Record {
	return vault.Record{
		ID:                 id,
		Title:              title,
		LastRotatedAt:      lastRotated,
		RotationPeriodDays: periodDays,
	}
}

func TestSelect(t *testing.T) {
	day := 24 * time.Hour
	records := []vault.Record{
		rec("a", "overdue-7", now.Add(-10*day), 3), // срок now-7d → просрочено на 7
		rec("b", "soon-2", now.Add(-1*day), 3),     // срок now+2d → скоро, через 2
		rec("c", "far-30", now, 30),                // срок now+30d → за окном lead(7d)
		{ID: "d", Title: "no-rotation"},            // ротация не настроена
		rec("e", "overdue-1", now.Add(-2*day), 1),  // срок now-1d → просрочено на 1
	}

	items := Select(records, now, 7*day)

	// Ожидаем a, e, b (по дате срока: -7d, -1d, +2d). c и d отфильтрованы.
	if len(items) != 3 {
		t.Fatalf("ожидалось 3 элемента, получено %d: %+v", len(items), items)
	}
	wantOrder := []string{"a", "e", "b"}
	for i, id := range wantOrder {
		if items[i].ID != id {
			t.Errorf("порядок[%d] = %q, ожидалось %q (%+v)", i, items[i].ID, id, items)
		}
	}

	a := items[0]
	if !a.Overdue || a.Days != 7 {
		t.Errorf("a: Overdue=%v Days=%d, ожидалось true/7", a.Overdue, a.Days)
	}
	b := items[2]
	if b.Overdue || b.Days != 2 {
		t.Errorf("b: Overdue=%v Days=%d, ожидалось false/2", b.Overdue, b.Days)
	}
}

func TestSelectEmpty(t *testing.T) {
	if items := Select(nil, now, 7*24*time.Hour); len(items) != 0 {
		t.Fatalf("ожидался пустой результат, получено %+v", items)
	}
	// Запись со сроком ровно «сегодня» (граница) считается просроченной, Days=0.
	r := rec("x", "today", now.Add(-3*24*time.Hour), 3) // срок ровно now
	items := Select([]vault.Record{r}, now, 0)
	if len(items) != 1 || !items[0].Overdue || items[0].Days != 0 {
		t.Fatalf("граничный «сегодня»: %+v", items)
	}
}

func TestFormat(t *testing.T) {
	if Format(nil) != "" {
		t.Error("пустой ввод должен давать пустую строку")
	}

	body := Format([]Item{
		{ID: "a", Title: "GitHub token", Overdue: true, Days: 7},
		{ID: "e", Title: "AWS key", Overdue: true, Days: 1},
		{ID: "b", Title: "DB password", Overdue: false, Days: 2},
		{ID: "t", Title: "Today cert", Overdue: true, Days: 0},
	})

	// Заголовок без секретов, секции «Просрочено»/«Скоро», корректные склонения.
	for _, want := range []string{
		"Напоминание о ротации",
		"Просрочено:", "«GitHub token» (просрочено на 7 дней)", "«AWS key» (просрочено на 1 день)",
		"«Today cert» (сегодня)",
		"Скоро:", "«DB password» (через 2 дня)",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("в теле нет %q\n---\n%s", want, body)
		}
	}
}

func TestPluralDays(t *testing.T) {
	cases := map[int]string{
		1: "1 день", 2: "2 дня", 4: "4 дня", 5: "5 дней",
		11: "11 дней", 14: "14 дней", 21: "21 день", 22: "22 дня", 25: "25 дней", 100: "100 дней",
	}
	for n, want := range cases {
		if got := days(n); got != want {
			t.Errorf("days(%d) = %q, ожидалось %q", n, got, want)
		}
	}
}
