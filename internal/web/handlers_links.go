package web

import (
	"net/http"
	"strings"

	"foxhole/internal/contour"
	"foxhole/internal/links"
)

// --- раздел «Ссылки» ---

// handleLinksList — полный список ссылок (GET, без фильтра: запрос/тег в URL не держим).
func (s *Server) handleLinksList(w http.ResponseWriter, r *http.Request) {
	s.renderLinksList(w, r, "", "")
}

// handleLinksSearch — поиск/фильтр ссылок. POST, а не GET: запрос и тег не уходят в URL/историю.
func (s *Server) handleLinksSearch(w http.ResponseWriter, r *http.Request) {
	s.renderLinksList(w, r, strings.TrimSpace(r.PostFormValue("q")), strings.TrimSpace(r.PostFormValue("tag")))
}

func (s *Server) renderLinksList(w http.ResponseWriter, r *http.Request, query, tag string) {
	s.withSession(w, r, func(sess *contour.Session, csrf string) {
		group, tags := filterValues(r)
		s.organizationHTML(w, sess, "links", viewData{
			Authed: true, CSRF: csrf,
			Links: sess.Links().FilterLabels(query, group, tags, sess.Vault().Groups()),
			Query: query, Tag: tag, FilterGroup: group, FilterTags: tags, FilterAction: "/links/search", FilterReset: "/links",
		})
	})
}

func (s *Server) handleLinksNewForm(w http.ResponseWriter, r *http.Request) {
	s.withSession(w, r, func(sess *contour.Session, csrf string) {
		s.organizationHTML(w, sess, "links_form", viewData{Authed: true, CSRF: csrf, LinkForm: &linkFormData{
			Action: "/links/new", SubmitLabel: "Добавить",
		}})
	})
}

func (s *Server) handleLinksCreate(w http.ResponseWriter, r *http.Request) {
	s.withSession(w, r, func(sess *contour.Session, csrf string) {
		l, errMsg := linkFromForm(r)
		if !sess.Vault().ValidGroup(l.GroupID) {
			errMsg = "группа не найдена"
		}
		if errMsg != "" {
			s.organizationHTML(w, sess, "links_form", viewData{Authed: true, CSRF: csrf,
				Error: errMsg, LinkForm: linkFormFromRequest(r, "/links/new", "Добавить")})
			return
		}
		if _, err := sess.Links().Add(l); err != nil {
			s.organizationHTML(w, sess, "links_form", viewData{Authed: true, CSRF: csrf,
				Error: err.Error(), LinkForm: linkFormFromRequest(r, "/links/new", "Добавить")})
			return
		}
		redirect(w, r, "/links")
	})
}

func (s *Server) handleLinksEditForm(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.withSession(w, r, func(sess *contour.Session, csrf string) {
		l, _, ok := sess.Links().Find(id)
		if !ok {
			http.NotFound(w, r)
			return
		}
		s.organizationHTML(w, sess, "links_form", viewData{Authed: true, CSRF: csrf, LinkForm: &linkFormData{
			Action: "/links/" + l.ID + "/edit", SubmitLabel: "Сохранить",
			GroupID: l.GroupID, ID: l.ID, Title: l.Title, URL: l.URL,
			Tags: strings.Join(l.Tags, ", "), Notes: l.Notes,
		}})
	})
}

func (s *Server) handleLinksUpdate(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.withSession(w, r, func(sess *contour.Session, csrf string) {
		l, _, ok := sess.Links().Find(id)
		if !ok {
			http.NotFound(w, r)
			return
		}
		upd, errMsg := linkFromForm(r)
		if !sess.Vault().ValidGroup(upd.GroupID) {
			errMsg = "группа не найдена"
		}
		upd.ID = l.ID
		if errMsg != "" {
			fd := linkFormFromRequest(r, "/links/"+l.ID+"/edit", "Сохранить")
			fd.ID = l.ID
			s.organizationHTML(w, sess, "links_form", viewData{Authed: true, CSRF: csrf, Error: errMsg, LinkForm: fd})
			return
		}
		if err := sess.Links().Update(upd); err != nil {
			fd := linkFormFromRequest(r, "/links/"+l.ID+"/edit", "Сохранить")
			fd.ID = l.ID
			s.organizationHTML(w, sess, "links_form", viewData{Authed: true, CSRF: csrf, Error: err.Error(), LinkForm: fd})
			return
		}
		redirect(w, r, "/links")
	})
}

func (s *Server) handleLinksDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.withSession(w, r, func(sess *contour.Session, _ string) {
		if err := sess.Links().Delete(id); err != nil {
			operationError(w)
			return
		}
		redirect(w, r, "/links")
	})
}

// linkFromForm читает поля формы и валидирует. Возвращает готовую ссылку и текст ошибки
// (пустой, если всё в порядке). URL проходит через links.ValidURL (схема http/https/xmpp).
func linkFromForm(r *http.Request) (links.Link, string) {
	var l links.Link
	l.GroupID = strings.TrimSpace(r.PostFormValue("group"))
	l.Title = strings.TrimSpace(r.PostFormValue("title"))
	l.Notes = r.PostFormValue("notes")
	for _, t := range strings.Split(r.PostFormValue("tags"), ",") {
		if t = strings.TrimSpace(t); t != "" {
			l.Tags = append(l.Tags, t)
		}
	}
	if l.Title == "" {
		return l, "название обязательно"
	}
	normURL, ok := links.ValidURL(r.PostFormValue("url"))
	if !ok {
		return l, "укажите корректный URL (схемы http, https или xmpp)"
	}
	l.URL = normURL
	return l, ""
}

func linkFormFromRequest(r *http.Request, action, label string) *linkFormData {
	return &linkFormData{
		Action: action, SubmitLabel: label, GroupID: strings.TrimSpace(r.PostFormValue("group")),
		Title: r.PostFormValue("title"), URL: r.PostFormValue("url"),
		Tags: r.PostFormValue("tags"), Notes: r.PostFormValue("notes"),
	}
}
