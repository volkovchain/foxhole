package web

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"foxhole/internal/chat"
	"foxhole/internal/contour"
)

func (s *Server) handleChat(w http.ResponseWriter, r *http.Request) {
	s.withSession(w, r, func(sess *contour.Session, csrf string) {
		st := sess.Chat()
		vd := viewData{Authed: true, CSRF: csrf, Accounts: st.ListAccounts()}
		// s.engine читаем под s.mu (его держит withSession).
		accID, state, lastErr := s.engine.Status()
		if state == chat.Connected {
			vd.ActiveAccount = accID
			vd.ConnStatus = state.String()
			vd.Conversations = st.Conversations(accID)
			vd.Contacts = s.engine.Contacts(accID)
			vd.Pending = s.engine.PendingRequests(accID)
			vd.Rooms = st.RoomConversations(accID)
		} else if lastErr != nil {
			vd.Error = "соединение: " + lastErr.Error()
		}
		s.html(w, "chat", vd)
	})
}

func (s *Server) handleChatAddAccount(w http.ResponseWriter, r *http.Request) {
	s.withSession(w, r, func(sess *contour.Session, _ string) {
		jid := strings.TrimSpace(r.PostFormValue("jid"))
		if jid == "" {
			redirect(w, r, "/chat")
			return
		}
		port, _ := strconv.Atoi(strings.TrimSpace(r.PostFormValue("port")))
		_, _ = sess.Chat().AddAccount(chat.Account{
			JID:      jid,
			Password: r.PostFormValue("password"),
			Server:   strings.TrimSpace(r.PostFormValue("server")),
			Port:     port,
			UseTor:   r.PostFormValue("use_tor") == "1",
		})
		redirect(w, r, "/chat")
	})
}

func (s *Server) handleChatDeleteAccount(w http.ResponseWriter, r *http.Request) {
	s.withSession(w, r, func(sess *contour.Session, _ string) {
		id := r.PostFormValue("account")
		if accID, state, _ := s.engine.Status(); state == chat.Connected && accID == id {
			s.engine.Disconnect()
		}
		_ = sess.Chat().DeleteAccount(id)
		redirect(w, r, "/chat")
	})
}

func (s *Server) handleChatConnect(w http.ResponseWriter, r *http.Request) {
	eng := s.currentEngine()
	if eng == nil {
		redirect(w, r, "/")
		return
	}
	_ = eng.Connect(r.PostFormValue("account")) // ошибка осядет в Status и покажется на /chat
	redirect(w, r, "/chat")
}

func (s *Server) handleChatDisconnect(w http.ResponseWriter, r *http.Request) {
	if eng := s.currentEngine(); eng != nil {
		eng.Disconnect()
	}
	redirect(w, r, "/chat")
}

func (s *Server) handleChatThread(w http.ResponseWriter, r *http.Request) {
	account := r.URL.Query().Get("account")
	peer := r.URL.Query().Get("peer")
	s.withSession(w, r, func(sess *contour.Session, csrf string) {
		th := sess.Chat().Thread(account, peer)
		_ = sess.Chat().MarkRead(account, peer, s.now())
		// s.engine читаем под s.mu (его держит withSession); вернёт {Supported:false},
		// если учётка не подключена или транспорт без E2E (loopback).
		sec := s.engine.SecurityState(account, peer)
		s.html(w, "thread", viewData{
			Authed: true, CSRF: csrf, Thread: th, Peer: peer, AccountID: account, Security: sec,
		})
	})
}

func (s *Server) handleChatContactAdd(w http.ResponseWriter, r *http.Request) {
	if eng := s.currentEngine(); eng != nil {
		jid := strings.TrimSpace(r.PostFormValue("jid"))
		if jid != "" {
			_ = eng.AddContact(r.PostFormValue("account"), jid, strings.TrimSpace(r.PostFormValue("name")))
		}
	}
	redirect(w, r, "/chat")
}

func (s *Server) handleChatContactRemove(w http.ResponseWriter, r *http.Request) {
	if eng := s.currentEngine(); eng != nil {
		_ = eng.RemoveContact(r.PostFormValue("account"), r.PostFormValue("jid"))
	}
	redirect(w, r, "/chat")
}

func (s *Server) handleChatContactApprove(w http.ResponseWriter, r *http.Request) {
	if eng := s.currentEngine(); eng != nil {
		_ = eng.ApproveContact(r.PostFormValue("account"), r.PostFormValue("jid"))
	}
	redirect(w, r, "/chat")
}

func (s *Server) handleChatContactDeny(w http.ResponseWriter, r *http.Request) {
	if eng := s.currentEngine(); eng != nil {
		_ = eng.DenyContact(r.PostFormValue("account"), r.PostFormValue("jid"))
	}
	redirect(w, r, "/chat")
}

func (s *Server) handleChatSMPStart(w http.ResponseWriter, r *http.Request) {
	account := r.PostFormValue("account")
	peer := r.PostFormValue("peer")
	if eng := s.currentEngine(); eng != nil {
		secret := strings.TrimSpace(r.PostFormValue("secret"))
		question := strings.TrimSpace(r.PostFormValue("question"))
		if secret != "" {
			_ = eng.StartSMP(account, peer, question, secret)
		}
	}
	redirect(w, r, threadURL(account, peer))
}

func (s *Server) handleChatSMPAnswer(w http.ResponseWriter, r *http.Request) {
	account := r.PostFormValue("account")
	peer := r.PostFormValue("peer")
	if eng := s.currentEngine(); eng != nil {
		secret := strings.TrimSpace(r.PostFormValue("secret"))
		if secret != "" {
			_ = eng.ProvideSMPSecret(account, peer, secret)
		}
	}
	redirect(w, r, threadURL(account, peer))
}

func (s *Server) handleChatSMPAbort(w http.ResponseWriter, r *http.Request) {
	account := r.PostFormValue("account")
	peer := r.PostFormValue("peer")
	if eng := s.currentEngine(); eng != nil {
		_ = eng.AbortSMP(account, peer)
	}
	redirect(w, r, threadURL(account, peer))
}

func (s *Server) handleChatOTRStart(w http.ResponseWriter, r *http.Request) {
	account := r.PostFormValue("account")
	peer := r.PostFormValue("peer")
	if eng := s.currentEngine(); eng != nil {
		_ = eng.StartSecure(account, peer) // ошибка/состояние отразятся на странице треда
	}
	redirect(w, r, threadURL(account, peer))
}

func (s *Server) handleChatOTREnd(w http.ResponseWriter, r *http.Request) {
	account := r.PostFormValue("account")
	peer := r.PostFormValue("peer")
	if eng := s.currentEngine(); eng != nil {
		_ = eng.EndSecure(account, peer)
	}
	redirect(w, r, threadURL(account, peer))
}

func (s *Server) handleChatSend(w http.ResponseWriter, r *http.Request) {
	eng := s.currentEngine()
	if eng == nil {
		redirect(w, r, "/")
		return
	}
	account := r.PostFormValue("account")
	peer := r.PostFormValue("peer")
	if msgBody := strings.TrimSpace(r.PostFormValue("body")); msgBody != "" {
		_ = eng.Send(account, peer, msgBody)
	}
	redirect(w, r, threadURL(account, peer))
}

func (s *Server) handleChatStart(w http.ResponseWriter, r *http.Request) {
	account := r.PostFormValue("account")
	peer := strings.TrimSpace(r.PostFormValue("peer"))
	if peer == "" {
		redirect(w, r, "/chat")
		return
	}
	redirect(w, r, threadURL(account, peer))
}

// --- групповые чаты (MUC) ---

func (s *Server) handleChatRoomJoin(w http.ResponseWriter, r *http.Request) {
	account := r.PostFormValue("account")
	room := strings.TrimSpace(r.PostFormValue("room"))
	nick := strings.TrimSpace(r.PostFormValue("nick"))
	if eng := s.currentEngine(); eng != nil && room != "" {
		if err := eng.JoinRoom(account, room, nick); err == nil {
			redirect(w, r, roomURL(account, room))
			return
		}
		// ошибка захода (напр. занятый ник) — вернёмся на /chat, статус осядет там
	}
	redirect(w, r, "/chat")
}

func (s *Server) handleChatRoomLeave(w http.ResponseWriter, r *http.Request) {
	if eng := s.currentEngine(); eng != nil {
		_ = eng.LeaveRoom(r.PostFormValue("account"), r.PostFormValue("room"))
	}
	redirect(w, r, "/chat")
}

func (s *Server) handleChatRoom(w http.ResponseWriter, r *http.Request) {
	account := r.URL.Query().Get("account")
	room := r.URL.Query().Get("room")
	s.withSession(w, r, func(sess *contour.Session, csrf string) {
		th := sess.Chat().RoomThread(account, room)
		_ = sess.Chat().MarkRead(account, room, s.now())
		nick := ""
		if rm, ok := sess.Chat().FindRoom(account, room); ok {
			nick = rm.Nick
		}
		// s.engine читаем под s.mu (его держит withSession); вернёт пусто, если не подключено
		// или транспорт без MUC (loopback).
		s.html(w, "room", viewData{
			Authed: true, CSRF: csrf, RoomThread: th, Room: room, AccountID: account,
			RoomNick: nick, Occupants: s.engine.RoomOccupants(account, room),
			Subject: s.engine.RoomSubject(account, room),
		})
	})
}

func (s *Server) handleChatRoomSend(w http.ResponseWriter, r *http.Request) {
	account := r.PostFormValue("account")
	room := r.PostFormValue("room")
	if eng := s.currentEngine(); eng != nil {
		if msgBody := strings.TrimSpace(r.PostFormValue("body")); msgBody != "" {
			_ = eng.SendRoom(account, room, msgBody)
		}
	}
	redirect(w, r, roomURL(account, room))
}

func (s *Server) handleChatRoomSubject(w http.ResponseWriter, r *http.Request) {
	account := r.PostFormValue("account")
	room := r.PostFormValue("room")
	if eng := s.currentEngine(); eng != nil {
		if subj := strings.TrimSpace(r.PostFormValue("subject")); subj != "" {
			_ = eng.SetRoomSubject(account, room, subj)
		}
	}
	redirect(w, r, roomURL(account, room))
}

func threadURL(account, peer string) string {
	return "/chat/thread?" + url.Values{"account": {account}, "peer": {peer}}.Encode()
}

func roomURL(account, room string) string {
	return "/chat/room?" + url.Values{"account": {account}, "room": {room}}.Encode()
}
