package web

import (
	"net/http"

	"foxhole/internal/contour"
	"foxhole/internal/crypto"
	"foxhole/internal/vault"
)

// Управление подставным (decoy) контуром. Все хендлеры доступны ТОЛЬКО из обычной (не-duress)
// сессии: в duress-сессии маршруты отдают 404, чтобы не выдать сам факт существования decoy —
// принуждающий, вошедший duress-паролём, не должен увидеть никаких следов управления decoy.
// Всё под requireAuth (валидная сессия + CSRF на POST); CSP/no-store — как у остального контура.

// handleDecoy — страница управления подставным сейфом (список записей + форма добавления).
func (s *Server) handleDecoy(w http.ResponseWriter, r *http.Request) {
	s.withSession(w, r, func(sess *contour.Session, csrf string) {
		if sess.IsDuress() {
			http.NotFound(w, r)
			return
		}
		if !sess.HasDecoy() {
			redirect(w, r, "/settings") // decoy не включён — там есть кнопка включения
			return
		}
		s.renderDecoy(w, sess, csrf, nil, "", "")
	})
}

// renderDecoy открывает decoy, собирает список записей и рендерит страницу. form!=nil сохраняет
// введённые значения при повторном показе формы с ошибкой. Держит s.mu (его удерживает withSession).
func (s *Server) renderDecoy(w http.ResponseWriter, sess *contour.Session, csrf string, form *formData, errMsg, flash string) {
	dv, err := sess.OpenDecoy()
	if err != nil {
		s.html(w, "decoy", viewData{Authed: true, CSRF: csrf, DecoyEnabled: true, Error: friendlyErr(err)})
		return
	}
	defer dv.Close()
	now := s.now()
	var rows []recordRow
	for _, rec := range dv.Vault().List() {
		rows = append(rows, s.row(rec, now))
	}
	if form == nil {
		form = &formData{Action: "/decoy/new", SubmitLabel: "Добавить в decoy", Types: recordTypes,
			Type: string(vault.TypePassword), RotationDays: "0"}
	}
	s.html(w, "decoy", viewData{
		Authed: true, CSRF: csrf, DecoyEnabled: true, Records: rows, Now: now,
		Form: form, Error: errMsg, Flash: flash,
	})
}

// handleDecoyEnable включает подставной контур: связывает decoy с duress-паролём (введённым здесь
// как параметр, НЕ через вход — crypto-erase не запускается). Только из обычной сессии.
func (s *Server) handleDecoyEnable(w http.ResponseWriter, r *http.Request) {
	s.withSession(w, r, func(sess *contour.Session, csrf string) {
		if sess.IsDuress() {
			http.NotFound(w, r)
			return
		}
		duress := []byte(r.PostFormValue("duress"))
		defer crypto.Zero(duress)
		if len(duress) == 0 {
			vd := s.settingsData(sess, csrf)
			vd.Error = "введите duress-пароль"
			s.html(w, "settings", vd)
			return
		}
		if err := sess.EnableDecoy(duress); err != nil {
			vd := s.settingsData(sess, csrf)
			vd.Error = friendlyErr(err)
			s.html(w, "settings", vd)
			return
		}
		redirect(w, r, "/decoy")
	})
}

// handleDecoyCreate добавляет запись в подставной сейф.
func (s *Server) handleDecoyCreate(w http.ResponseWriter, r *http.Request) {
	s.withSession(w, r, func(sess *contour.Session, csrf string) {
		if sess.IsDuress() {
			http.NotFound(w, r)
			return
		}
		if !sess.HasDecoy() {
			redirect(w, r, "/settings")
			return
		}
		rec := recordFromForm(r)
		if rec.Title == "" || rec.Secret == "" {
			s.renderDecoy(w, sess, csrf, formFromRequest(r, "/decoy/new", "Добавить в decoy"),
				"название и секрет обязательны", "")
			return
		}
		if msg := normalizeTOTP(&rec); msg != "" {
			s.renderDecoy(w, sess, csrf, formFromRequest(r, "/decoy/new", "Добавить в decoy"), msg, "")
			return
		}
		if rec.RotationPeriodDays > 0 {
			rec.LastRotatedAt = s.now().UTC()
		}
		dv, err := sess.OpenDecoy()
		if err != nil {
			redirect(w, r, "/settings")
			return
		}
		defer dv.Close()
		if _, err := dv.Vault().Add(rec); err != nil {
			s.renderDecoy(w, sess, csrf, formFromRequest(r, "/decoy/new", "Добавить в decoy"), err.Error(), "")
			return
		}
		redirect(w, r, "/decoy")
	})
}

// handleDecoyDelete удаляет запись из подставного сейфа.
func (s *Server) handleDecoyDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.withSession(w, r, func(sess *contour.Session, _ string) {
		if sess.IsDuress() {
			http.NotFound(w, r)
			return
		}
		if !sess.HasDecoy() {
			redirect(w, r, "/settings")
			return
		}
		dv, err := sess.OpenDecoy()
		if err != nil {
			redirect(w, r, "/settings")
			return
		}
		defer dv.Close()
		_ = dv.Vault().Delete(id)
		redirect(w, r, "/decoy")
	})
}
