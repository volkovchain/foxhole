package web

import (
	"net/http"
	"strings"

	"foxhole/internal/contour"
	"foxhole/internal/organize"
)

type tagChoice struct {
	Name     string
	Selected bool
}

// organizationHTML вызывается только под withSession. Справочник общий для трёх разделов.
func (s *Server) organizationHTML(w http.ResponseWriter, sess *contour.Session, page string, data viewData) {
	data.Groups = sess.Vault().Groups()
	data.GroupNames = map[string]string{}
	for _, group := range data.Groups {
		data.GroupNames[group.ID] = group.Name
	}
	tags := append(sess.Vault().AllTags(), sess.Links().AllTags()...)
	for _, kind := range []string{"btc", "xmr"} {
		tags = append(tags, sess.Wallet().Labels(kind).Tags...)
	}
	data.AllTags = organize.SortedTags(tags)
	if data.Form != nil {
		data.SelectedGroup = organize.EffectiveGroup(data.Groups, data.Form.GroupID)
	}
	if data.LinkForm != nil {
		data.SelectedGroup = organize.EffectiveGroup(data.Groups, data.LinkForm.GroupID)
	}
	for _, tag := range data.AllTags {
		selected := false
		for _, chosen := range data.FilterTags {
			if strings.EqualFold(tag, chosen) {
				selected = true
				break
			}
		}
		data.TagChoices = append(data.TagChoices, tagChoice{Name: tag, Selected: selected})
	}
	s.html(w, page, data)
}

func filterValues(r *http.Request) (string, []string) {
	if r.Method != http.MethodPost {
		return "", nil
	}
	_ = r.ParseForm()
	tags := append([]string(nil), r.PostForm["tag"]...)
	tags = append(tags, organize.ParseTags(r.PostFormValue("filter_tags"))...)
	return strings.TrimSpace(r.PostFormValue("group")), organize.Tags(tags)
}

func (s *Server) handleGroups(w http.ResponseWriter, r *http.Request) {
	s.withSession(w, r, func(sess *contour.Session, csrf string) {
		s.organizationHTML(w, sess, "groups", viewData{Authed: true, CSRF: csrf})
	})
}

func (s *Server) handleGroupSave(w http.ResponseWriter, r *http.Request) {
	s.withSession(w, r, func(sess *contour.Session, csrf string) {
		if err := sess.Vault().SaveGroup(r.PostFormValue("id"), r.PostFormValue("name")); err != nil {
			s.organizationHTML(w, sess, "groups", viewData{Authed: true, CSRF: csrf, Error: err.Error()})
			return
		}
		redirect(w, r, "/groups")
	})
}

func (s *Server) handleGroupDelete(w http.ResponseWriter, r *http.Request) {
	s.withSession(w, r, func(sess *contour.Session, csrf string) {
		if err := sess.Vault().DeleteGroup(r.PostFormValue("id")); err != nil {
			s.organizationHTML(w, sess, "groups", viewData{Authed: true, CSRF: csrf, Error: "не удалось удалить группу"})
			return
		}
		redirect(w, r, "/groups")
	})
}

func (s *Server) handleWalletLabels(w http.ResponseWriter, r *http.Request) {
	s.withSession(w, r, func(sess *contour.Session, csrf string) {
		kind := r.PathValue("kind")
		group := strings.TrimSpace(r.PostFormValue("group"))
		if !sess.Vault().ValidGroup(group) {
			http.Error(w, "группа не найдена", http.StatusBadRequest)
			return
		}
		if err := sess.Wallet().SetLabels(kind, organize.Labels{GroupID: group, Tags: organize.ParseTags(r.PostFormValue("tags"))}); err != nil {
			operationError(w)
			return
		}
		redirect(w, r, "/wallet")
	})
}
