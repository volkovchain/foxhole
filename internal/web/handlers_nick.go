package web

import (
	"crypto/rand"
	"net/http"
	"strconv"

	"foxhole/internal/contour"
	"foxhole/internal/nickgen"
)

// handleNickForm — GET-страница утилиты генерации никнеймов (пустой батч + форма).
// Утилита под requireAuth; генерация полностью офлайн, доступность НЕ проверяется.
func (s *Server) handleNickForm(w http.ResponseWriter, r *http.Request) {
	s.withSession(w, r, func(_ *contour.Session, csrf string) {
		s.html(w, "nick", viewData{Authed: true, CSRF: csrf, Nick: newNickView()})
	})
}

// handleNickGen — POST-поток генерации (без JS): сервер генерирует батч по опциям
// формы и повторно рендерит ту же страницу с результатом. Через POST (не GET) —
// как и генератор секретов; ники не уходят в URL/историю, no-store уже стоит.
func (s *Server) handleNickGen(w http.ResponseWriter, r *http.Request) {
	s.withSession(w, r, func(_ *contour.Session, csrf string) {
		nv := newNickView()
		nv.Count = clampCount(atoiOr(r.PostFormValue("count"), nickgen.DefaultCount))
		nv.Length = atoiClampNonNeg(r.PostFormValue("len"))
		nv.Style = r.PostFormValue("style")
		nv.Level = parseLevel(r.PostFormValue("level"))
		nv.Theme = r.PostFormValue("theme")
		nv.Culture = r.PostFormValue("culture")

		opts := nickgen.Options{
			Count: nv.Count, Length: nv.Length, Style: nv.Style,
			Level: nv.Level, Theme: nv.Theme, Culture: nv.Culture,
		}
		var errMsg string
		if cands, err := nickgen.Generate(opts, rand.Reader); err != nil {
			errMsg = err.Error()
		} else {
			nv.Candidates = cands
		}
		s.html(w, "nick", viewData{Authed: true, CSRF: csrf, Nick: nv, Error: errMsg})
	})
}

// clampCount загоняет число кандидатов в допустимый диапазон (иначе Generate
// вернул бы ErrCount): <1 → дефолт, >MaxCount → MaxCount.
func clampCount(n int) int {
	if n < 1 {
		return nickgen.DefaultCount
	}
	if n > nickgen.MaxCount {
		return nickgen.MaxCount
	}
	return n
}

// atoiOr парсит целое или возвращает def при пустом/некорректном вводе.
func atoiOr(s string, def int) int {
	if v, err := strconv.Atoi(s); err == nil {
		return v
	}
	return def
}

// atoiClampNonNeg парсит неотрицательное целое (мягкий потолок длины); всё
// прочее → 0 (без ограничения).
func atoiClampNonNeg(s string) int {
	if v, err := strconv.Atoi(s); err == nil && v > 0 {
		return v
	}
	return 0
}

// parseLevel переводит значение формы в уровень регулятора.
func parseLevel(s string) int {
	switch s {
	case "realistic":
		return nickgen.LevelRealistic
	case "unique":
		return nickgen.LevelUnique
	default:
		return nickgen.LevelBalanced
	}
}
