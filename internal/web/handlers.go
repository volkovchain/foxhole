package web

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"foxhole/internal/chat"
	"foxhole/internal/contour"
	"foxhole/internal/crypto"
	"foxhole/internal/otp"
	"foxhole/internal/pwgen"
	"foxhole/internal/vault"
)

// --- корень / настройка / вход ---

func (s *Server) handleRoot(w http.ResponseWriter, r *http.Request) {
	if !s.contour.Exists() {
		s.html(w, "setup", viewData{CSRF: s.preAuthCSRF()})
		return
	}
	if s.sessionValid(r) {
		redirect(w, r, "/vault")
		return
	}
	s.html(w, "login", viewData{CSRF: s.preAuthCSRF()})
}

func (s *Server) handleSetup(w http.ResponseWriter, r *http.Request) {
	if !s.checkPreAuthCSRF(r) {
		http.Error(w, "недействительный CSRF-токен", http.StatusForbidden)
		return
	}
	if s.contour.Exists() {
		redirect(w, r, "/")
		return
	}
	login := []byte(r.PostFormValue("login"))
	login2 := []byte(r.PostFormValue("login_confirm"))
	duress := []byte(r.PostFormValue("duress"))
	duress2 := []byte(r.PostFormValue("duress_confirm"))
	defer zeroAll(login, login2, duress, duress2)

	switch {
	case len(login) == 0 || len(duress) == 0:
		s.html(w, "setup", viewData{CSRF: s.preAuthCSRF(), Error: "пароли не должны быть пустыми"})
	case !bytesEqual(login, login2) || !bytesEqual(duress, duress2):
		s.html(w, "setup", viewData{CSRF: s.preAuthCSRF(), Error: "пароли не совпадают"})
	case bytesEqual(login, duress):
		s.html(w, "setup", viewData{CSRF: s.preAuthCSRF(), Error: "пароль входа и duress-пароль должны различаться"})
	default:
		if err := s.contour.Init(login, duress); err != nil {
			s.html(w, "setup", viewData{CSRF: s.preAuthCSRF(), Error: err.Error()})
			return
		}
		s.mu.Lock()
		s.rotatePreAuthCSRFLocked()
		s.mu.Unlock()
		redirect(w, r, "/")
	}
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	// Проверка backoff и сам Argon2id образуют одну сериализованную операцию. Иначе несколько
	// одновременных запросов проходят lockUntil до того, как первый увеличит failCount, и каждый
	// выделяет production Memory cost Argon2id.
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	if !s.checkPreAuthCSRF(r) {
		http.Error(w, "недействительный CSRF-токен", http.StatusForbidden)
		return
	}

	if !s.contour.Exists() {
		redirect(w, r, "/")
		return
	}

	s.mu.Lock()
	if now := s.now(); now.Before(s.lockUntil) {
		wait := int(s.lockUntil.Sub(now).Seconds()) + 1
		s.mu.Unlock()
		s.html(w, "login", viewData{CSRF: s.preAuthCSRF(), Error: fmt.Sprintf("слишком много попыток, подождите ~%d с", wait)})
		return
	}
	s.mu.Unlock()

	pw := []byte(r.PostFormValue("password"))
	sess, outcome, err := s.contour.Unlock(pw)
	crypto.Zero(pw)
	if err != nil {
		s.html(w, "login", viewData{CSRF: s.preAuthCSRF(), Error: "не удалось открыть контур"})
		return
	}
	if outcome == contour.Wrong {
		s.mu.Lock()
		s.failCount++
		s.lockUntil = s.now().Add(s.backoffLocked())
		s.mu.Unlock()
		s.html(w, "login", viewData{CSRF: s.preAuthCSRF(), Error: "неверный пароль"})
		return
	}

	// Normal или Duress: устанавливаем сессию. Подменная (duress) ведёт себя как обычная.
	// Прямой login может пересечься с уже открытой браузерной сессией. Сначала закрываем её через
	// lifecycle barrier, чтобы wallet/network-операции не пересеклись с заменой DEK.
	s.Lock()
	s.lifecycle.Lock()
	s.mu.Lock()
	s.establishLocked(sess)
	s.rotatePreAuthCSRFLocked()
	token := s.token
	s.mu.Unlock()
	s.lifecycle.Unlock()
	setSessionCookie(w, token)
	redirect(w, r, "/vault")
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	s.Lock()
	clearSessionCookie(w)
	redirect(w, r, "/")
}

// --- сейф ---

// handleList — полный список сейфа (GET, без фильтра: поисковый запрос и тег в URL не держим).
func (s *Server) handleList(w http.ResponseWriter, r *http.Request) {
	s.renderVaultList(w, r, "", "")
}

// handleListSearch — поиск/фильтр сейфа. POST, а не GET: запрос и тег не уходят в URL/историю
// браузера (как у генератора паролей). Тег-фильтр тоже приходит как POST (кнопки-теги в списке).
func (s *Server) handleListSearch(w http.ResponseWriter, r *http.Request) {
	s.renderVaultList(w, r, strings.TrimSpace(r.PostFormValue("q")), strings.TrimSpace(r.PostFormValue("tag")))
}

func (s *Server) renderVaultList(w http.ResponseWriter, r *http.Request, query, tag string) {
	s.withSession(w, r, func(sess *contour.Session, csrf string) {
		group, tags := filterValues(r)
		now := s.now()
		var rows []recordRow
		for _, rec := range sess.Vault().FilterLabels(query, group, tags) {
			rows = append(rows, s.row(rec, now))
		}
		s.organizationHTML(w, sess, "list", viewData{
			Authed: true, CSRF: csrf, Records: rows, Now: now,
			Query: query, Tag: tag, FilterGroup: group, FilterTags: tags, FilterAction: "/vault/search", FilterReset: "/vault",
		})
	})
}

func (s *Server) handleView(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.withSession(w, r, func(sess *contour.Session, csrf string) {
		rec, _, ok := sess.Vault().Find(id)
		if !ok {
			http.NotFound(w, r)
			return
		}
		s.organizationHTML(w, sess, "view", viewData{Authed: true, CSRF: csrf, Rec: s.recordView(*rec)})
	})
}

func (s *Server) handleNewForm(w http.ResponseWriter, r *http.Request) {
	s.withSession(w, r, func(sess *contour.Session, csrf string) {
		s.organizationHTML(w, sess, "form", viewData{Authed: true, CSRF: csrf, Form: &formData{
			Action: "/vault/new", SubmitLabel: "Добавить", Types: recordTypes,
			Type: string(vault.TypePassword), RotationDays: "0",
		}})
	})
}

func (s *Server) handleCreate(w http.ResponseWriter, r *http.Request) {
	s.withSession(w, r, func(sess *contour.Session, csrf string) {
		rec := recordFromForm(r)
		if !sess.Vault().ValidGroup(rec.GroupID) {
			s.organizationHTML(w, sess, "form", viewData{Authed: true, CSRF: csrf, Error: "группа не найдена", Form: formFromRequest(r, "/vault/new", "Добавить")})
			return
		}
		if rec.Title == "" || rec.Secret == "" {
			s.organizationHTML(w, sess, "form", viewData{Authed: true, CSRF: csrf,
				Error: "название и секрет обязательны", Form: formFromRequest(r, "/vault/new", "Добавить")})
			return
		}
		if msg := normalizeTOTP(&rec); msg != "" {
			s.organizationHTML(w, sess, "form", viewData{Authed: true, CSRF: csrf,
				Error: msg, Form: formFromRequest(r, "/vault/new", "Добавить")})
			return
		}
		if rec.RotationPeriodDays > 0 {
			rec.LastRotatedAt = s.now().UTC()
		}
		if _, err := sess.Vault().Add(rec); err != nil {
			s.organizationHTML(w, sess, "form", viewData{Authed: true, CSRF: csrf,
				Error: err.Error(), Form: formFromRequest(r, "/vault/new", "Добавить")})
			return
		}
		redirect(w, r, "/vault")
	})
}

// handleGenerate — серверный (без JS) путь генерации секрета: сервер создаёт случайную
// строку через CSPRNG и повторно рендерит форму с предзаполненным значением, сохраняя
// прочие поля. Значение приходит в POST-теле и уходит в форму (не в URL/историю; no-store
// уже стоит), не логируется. Скрытое поле gen_action хранит настоящий Action формы
// (создание или правку), чтобы один эндпоинт обслуживал оба потока. С включённым JS этот
// путь не задействуется — клиент генерирует локально (см. static/app.js).
func (s *Server) handleGenerate(w http.ResponseWriter, r *http.Request) {
	s.withSession(w, r, func(sess *contour.Session, csrf string) {
		action := orDefault(r.PostFormValue("gen_action"), "/vault/new")
		label := "Добавить"
		if action != "/vault/new" {
			label = "Сохранить"
		}
		fd := formFromRequest(r, action, label)
		opts := pwgen.DefaultOptions()
		if secret, err := pwgen.Random(opts); err == nil {
			fd.Secret = secret
			fd.GenEntropy = pwgen.RandomEntropy(opts)
		}
		s.organizationHTML(w, sess, "form", viewData{Authed: true, CSRF: csrf, Form: fd})
	})
}

func (s *Server) handleEditForm(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.withSession(w, r, func(sess *contour.Session, csrf string) {
		rec, _, ok := sess.Vault().Find(id)
		if !ok {
			http.NotFound(w, r)
			return
		}
		secret := rec.Secret
		// Для TOTP показываем сохранённый сид как otpauth://-URI: повторное сохранение через
		// Parse восстановит все параметры (иначе голый base32 сбросил бы algo/digits/period к
		// дефолтам SHA1/6/30).
		if rec.Type == vault.TypeTOTP {
			if k, err := otp.NewKey(rec.Secret, rec.TOTPAlgo, rec.TOTPDigits, rec.TOTPPeriod); err == nil {
				secret = k.URI(rec.Title)
			}
		}
		s.organizationHTML(w, sess, "form", viewData{Authed: true, CSRF: csrf, Form: &formData{
			Action: "/vault/" + rec.ID + "/edit", SubmitLabel: "Сохранить", Types: recordTypes,
			ID: rec.ID, Title: rec.Title, Type: string(rec.Type), Username: rec.Username,
			GroupID: rec.GroupID, Host: rec.Host, Tags: strings.Join(rec.Tags, ", "), Notes: rec.Notes,
			RotationDays: strconv.Itoa(rec.RotationPeriodDays), Secret: secret,
		}})
	})
}

func (s *Server) handleUpdate(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.withSession(w, r, func(sess *contour.Session, csrf string) {
		rec, _, ok := sess.Vault().Find(id)
		if !ok {
			http.NotFound(w, r)
			return
		}
		upd := recordFromForm(r)
		if !sess.Vault().ValidGroup(upd.GroupID) {
			s.organizationHTML(w, sess, "form", viewData{Authed: true, CSRF: csrf, Error: "группа не найдена", Form: formFromRequest(r, "/vault/"+id+"/edit", "Сохранить")})
			return
		}
		upd.ID = rec.ID
		upd.LastRotatedAt = rec.LastRotatedAt // ротацию и историю правка не трогает
		upd.History = rec.History
		if upd.Title == "" || upd.Secret == "" {
			fd := formFromRequest(r, "/vault/"+rec.ID+"/edit", "Сохранить")
			fd.ID = rec.ID
			s.organizationHTML(w, sess, "form", viewData{Authed: true, CSRF: csrf, Error: "название и секрет обязательны", Form: fd})
			return
		}
		if msg := normalizeTOTP(&upd); msg != "" {
			fd := formFromRequest(r, "/vault/"+rec.ID+"/edit", "Сохранить")
			fd.ID = rec.ID
			s.organizationHTML(w, sess, "form", viewData{Authed: true, CSRF: csrf, Error: msg, Form: fd})
			return
		}
		if err := sess.Vault().Update(upd); err != nil {
			s.organizationHTML(w, sess, "form", viewData{Authed: true, CSRF: csrf, Error: err.Error(),
				Form: formFromRequest(r, "/vault/"+rec.ID+"/edit", "Сохранить")})
			return
		}
		redirect(w, r, "/vault/"+rec.ID)
	})
}

func (s *Server) handleDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.withSession(w, r, func(sess *contour.Session, _ string) {
		if err := sess.Vault().Delete(id); err != nil {
			operationError(w)
			return
		}
		redirect(w, r, "/vault")
	})
}

func (s *Server) handleRotate(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.withSession(w, r, func(sess *contour.Session, _ string) {
		sec := r.PostFormValue("secret")
		if strings.TrimSpace(sec) != "" {
			if err := sess.Vault().Rotate(id, sec, s.now()); err != nil {
				operationError(w)
				return
			}
		}
		redirect(w, r, "/vault/"+id)
	})
}

// --- настройки ---

func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request) {
	s.withSession(w, r, func(sess *contour.Session, csrf string) {
		s.html(w, "settings", s.settingsData(sess, csrf))
	})
}

// settingsData собирает базовую модель страницы Настроек, включая управление
// учётками XMPP (перенесено сюда из «горячего» пути чата) и текущий статус
// соединения. Вызывается под s.mu (его держит withSession).
func (s *Server) settingsData(sess *contour.Session, csrf string) viewData {
	vd := viewData{Authed: true, CSRF: csrf, Accounts: sess.Chat().ListAccounts()}
	if accID, state, _ := s.engine.Status(); state == chat.Connected {
		vd.ActiveAccount = accID
		vd.ConnStatus = state.String()
	}
	// Управление decoy показываем только в обычной сессии: в duress-сессии секция скрыта, чтобы
	// не выдать принуждающему существование подставного механизма.
	vd.IsDuress = sess.IsDuress()
	vd.DecoyEnabled = !sess.IsDuress() && sess.HasDecoy()
	return vd
}

func (s *Server) handlePasswd(w http.ResponseWriter, r *http.Request) {
	s.withSession(w, r, func(sess *contour.Session, csrf string) {
		vd := s.settingsData(sess, csrf)
		np := []byte(r.PostFormValue("new"))
		nc := []byte(r.PostFormValue("new_confirm"))
		defer zeroAll(np, nc)
		if len(np) == 0 || !bytesEqual(np, nc) {
			vd.Error = "пароли пусты или не совпадают"
			s.html(w, "settings", vd)
			return
		}
		if err := sess.ChangeLoginPassword(np); err != nil {
			vd.Error = friendlyErr(err)
			s.html(w, "settings", vd)
			return
		}
		vd.Flash = "Пароль входа изменён."
		s.html(w, "settings", vd)
	})
}

func (s *Server) handleSetDuress(w http.ResponseWriter, r *http.Request) {
	s.withSession(w, r, func(sess *contour.Session, csrf string) {
		vd := s.settingsData(sess, csrf)
		np := []byte(r.PostFormValue("new"))
		nc := []byte(r.PostFormValue("new_confirm"))
		defer zeroAll(np, nc)
		if len(np) == 0 || !bytesEqual(np, nc) {
			vd.Error = "пароли пусты или не совпадают"
			s.html(w, "settings", vd)
			return
		}
		if err := sess.SetDuressPassword(np); err != nil {
			vd.Error = friendlyErr(err)
			s.html(w, "settings", vd)
			return
		}
		vd.Flash = "Duress-пароль изменён."
		s.html(w, "settings", vd)
	})
}

// --- backoff / cookie / helpers ---

// backoffLocked вычисляет задержку до следующей попытки. Держит s.mu.
func (s *Server) backoffLocked() time.Duration {
	d := time.Second << uint(min(s.failCount-1, 8)) // 1,2,4,…,256 с
	return min(d, 5*time.Minute)
}

func setSessionCookie(w http.ResponseWriter, token string) {
	http.SetCookie(w, &http.Cookie{
		Name: cookieName, Value: token, Path: "/",
		HttpOnly: true, SameSite: http.SameSiteStrictMode,
		// Secure не ставим: .onion работает по http (транспорт шифрует Tor); Secure требует
		// https и привёл бы к отбрасыванию cookie.
	})
}

func clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name: cookieName, Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, SameSite: http.SameSiteStrictMode,
	})
}

func (s *Server) row(rec vault.Record, now time.Time) recordRow {
	row := recordRow{GroupID: rec.GroupID, ID: rec.ID, Title: rec.Title, Type: rec.Type, Username: rec.Username, Tags: rec.Tags}
	if due, ok := rec.NextRotationDue(); ok {
		row.NextDue = due.Format("2006-01-02")
		row.Overdue = now.After(due)
	}
	return row
}

func (s *Server) recordView(rec vault.Record) *recordView {
	rv := &recordView{Record: rec}
	if due, ok := rec.NextRotationDue(); ok {
		rv.NextDue = due.Format("2006-01-02")
		rv.Overdue = s.now().After(due)
	}
	if rec.Type == vault.TypeTOTP {
		s.fillTOTP(rv, rec)
	}
	return rv
}

// fillTOTP считает текущий/следующий TOTP-код и остаток времени на момент рендера (UTC).
// Битый сид не роняет карточку — показываем TOTPError вместо кода.
func (s *Server) fillTOTP(rv *recordView, rec vault.Record) {
	rv.IsTOTP = true
	k, err := otp.NewKey(rec.Secret, rec.TOTPAlgo, rec.TOTPDigits, rec.TOTPPeriod)
	if err != nil {
		rv.TOTPError = "не удалось прочитать TOTP-сид записи"
		return
	}
	now := s.now().UTC()
	until := k.ValidUntil(now)
	rv.TOTPCode = k.Code(now)
	rv.TOTPNext = k.Code(until)
	if rem := int(k.Remaining(now).Seconds()); rem > 0 {
		rv.TOTPRemaining = rem
	} else {
		rv.TOTPRemaining = 1
	}
	rv.TOTPValidUntil = until.Local().Format("15:04:05")
}

// normalizeTOTP валидирует и нормализует TOTP-запись на вводе: сид принимается как otpauth://-URI
// или голый base32, приводится к каноническому base32 (в Secret), параметры раскладываются по
// полям записи. Логин предзаполняется из otpauth-account, если пуст. Для не-TOTP — no-op.
// Возвращает текст ошибки для показа в форме (пустая строка — успех); 500 не провоцирует.
func normalizeTOTP(rec *vault.Record) string {
	if rec.Type != vault.TypeTOTP {
		return ""
	}
	k, err := otp.Parse(rec.Secret)
	if err != nil {
		return "неверный TOTP-сид: " + strings.TrimPrefix(err.Error(), "otp: ")
	}
	rec.Secret = otp.EncodeSecret(k.Secret)
	rec.TOTPAlgo = k.Algo.String()
	rec.TOTPDigits = k.Digits
	rec.TOTPPeriod = k.Period
	if rec.Username == "" && k.Account != "" {
		rec.Username = k.Account
	}
	return ""
}

func recordFromForm(r *http.Request) vault.Record {
	var rec vault.Record
	rec.GroupID = strings.TrimSpace(r.PostFormValue("group"))
	rec.Title = strings.TrimSpace(r.PostFormValue("title"))
	rec.Type = vault.RecordType(orDefault(r.PostFormValue("type"), string(vault.TypePassword)))
	rec.Username = strings.TrimSpace(r.PostFormValue("username"))
	rec.Host = strings.TrimSpace(r.PostFormValue("host"))
	rec.Notes = r.PostFormValue("notes")
	rec.Secret = r.PostFormValue("secret")
	for _, t := range strings.Split(r.PostFormValue("tags"), ",") {
		if t = strings.TrimSpace(t); t != "" {
			rec.Tags = append(rec.Tags, t)
		}
	}
	if n, err := strconv.Atoi(strings.TrimSpace(r.PostFormValue("rotation_days"))); err == nil {
		rec.RotationPeriodDays = n
	}
	return rec
}

func formFromRequest(r *http.Request, action, label string) *formData {
	return &formData{
		Action: action, SubmitLabel: label, Types: recordTypes, GroupID: strings.TrimSpace(r.PostFormValue("group")),
		Title: r.PostFormValue("title"), Type: r.PostFormValue("type"),
		Username: r.PostFormValue("username"), Host: r.PostFormValue("host"),
		Tags: r.PostFormValue("tags"), Notes: r.PostFormValue("notes"),
		RotationDays: r.PostFormValue("rotation_days"), Secret: r.PostFormValue("secret"),
	}
}

func friendlyErr(err error) string {
	if errors.Is(err, crypto.ErrSamePassword) {
		return "новый пароль совпадает с другим паролём контура — выберите иной"
	}
	return err.Error()
}

func bytesEqual(a, b []byte) bool {
	return subtle.ConstantTimeCompare(a, b) == 1
}

func zeroAll(bs ...[]byte) {
	for _, b := range bs {
		crypto.Zero(b)
	}
}

func orDefault(s, def string) string {
	if strings.TrimSpace(s) == "" {
		return def
	}
	return s
}
