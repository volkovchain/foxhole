package web

import (
	"errors"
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
		_, err := sess.Chat().AddAccount(chat.Account{
			JID:      jid,
			Password: r.PostFormValue("password"),
			Server:   strings.TrimSpace(r.PostFormValue("server")),
			Port:     port,
			UseTor:   r.PostFormValue("use_tor") == "1",
		})
		if err != nil {
			operationError(w)
			return
		}
		redirect(w, r, "/chat")
	})
}

func (s *Server) handleChatDeleteAccount(w http.ResponseWriter, r *http.Request) {
	s.withSession(w, r, func(sess *contour.Session, _ string) {
		id := r.PostFormValue("account")
		if accID, state, _ := s.engine.Status(); state == chat.Connected && accID == id {
			s.engine.Disconnect()
		}
		if err := sess.Chat().DeleteAccount(id); err != nil {
			operationError(w)
			return
		}
		redirect(w, r, "/chat")
	})
}

func (s *Server) handleChatConnect(w http.ResponseWriter, r *http.Request) {
	eng := s.currentEngine()
	if eng == nil {
		redirect(w, r, "/")
		return
	}
	if err := eng.Connect(r.PostFormValue("account")); err != nil {
		operationError(w)
		return
	}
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
		if err := sess.Chat().MarkRead(account, peer, s.now()); err != nil {
			operationError(w)
			return
		}
		// s.engine читаем под s.mu (его держит withSession); вернёт {Supported:false},
		// если учётка не подключена или транспорт без E2E (loopback).
		sec := s.engine.SecurityState(account, peer)
		vd := viewData{
			Authed: true, CSRF: csrf, Thread: th, Peer: peer, AccountID: account, Security: sec,
		}
		if r.URL.Query().Get("pending") == "1" {
			vd.Error = "Защищённая сессия устанавливается. После появления статуса OTR повторите отправку."
		}
		s.html(w, "thread", vd)
	})
}

func (s *Server) handleChatContactAdd(w http.ResponseWriter, r *http.Request) {
	if eng := s.currentEngine(); eng != nil {
		jid := strings.TrimSpace(r.PostFormValue("jid"))
		if jid != "" {
			if err := eng.AddContact(r.PostFormValue("account"), jid, strings.TrimSpace(r.PostFormValue("name"))); err != nil {
				operationError(w)
				return
			}
		}
	}
	redirect(w, r, "/chat")
}

func (s *Server) handleChatContactRemove(w http.ResponseWriter, r *http.Request) {
	if eng := s.currentEngine(); eng != nil {
		if err := eng.RemoveContact(r.PostFormValue("account"), r.PostFormValue("jid")); err != nil {
			operationError(w)
			return
		}
	}
	redirect(w, r, "/chat")
}

func (s *Server) handleChatContactApprove(w http.ResponseWriter, r *http.Request) {
	if eng := s.currentEngine(); eng != nil {
		if err := eng.ApproveContact(r.PostFormValue("account"), r.PostFormValue("jid")); err != nil {
			operationError(w)
			return
		}
	}
	redirect(w, r, "/chat")
}

func (s *Server) handleChatContactDeny(w http.ResponseWriter, r *http.Request) {
	if eng := s.currentEngine(); eng != nil {
		if err := eng.DenyContact(r.PostFormValue("account"), r.PostFormValue("jid")); err != nil {
			operationError(w)
			return
		}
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
			if err := eng.StartSMP(account, peer, question, secret); err != nil {
				operationError(w)
				return
			}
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
			if err := eng.ProvideSMPSecret(account, peer, secret); err != nil {
				operationError(w)
				return
			}
		}
	}
	redirect(w, r, threadURL(account, peer))
}

func (s *Server) handleChatSMPAbort(w http.ResponseWriter, r *http.Request) {
	account := r.PostFormValue("account")
	peer := r.PostFormValue("peer")
	if eng := s.currentEngine(); eng != nil {
		if err := eng.AbortSMP(account, peer); err != nil {
			operationError(w)
			return
		}
	}
	redirect(w, r, threadURL(account, peer))
}

func (s *Server) handleChatOTRStart(w http.ResponseWriter, r *http.Request) {
	account := r.PostFormValue("account")
	peer := r.PostFormValue("peer")
	if eng := s.currentEngine(); eng != nil {
		if err := eng.StartSecure(account, peer); err != nil {
			operationError(w)
			return
		}
	}
	redirect(w, r, threadURL(account, peer))
}

func (s *Server) handleChatOTREnd(w http.ResponseWriter, r *http.Request) {
	account := r.PostFormValue("account")
	peer := r.PostFormValue("peer")
	if eng := s.currentEngine(); eng != nil {
		if err := eng.EndSecure(account, peer); err != nil {
			operationError(w)
			return
		}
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
		if err := eng.Send(account, peer, msgBody); errors.Is(err, chat.ErrSecureSessionPending) {
			redirect(w, r, threadURL(account, peer)+"&pending=1")
			return
		} else if err != nil {
			operationError(w)
			return
		}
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
		operationError(w)
		return
	}
	redirect(w, r, "/chat")
}

func (s *Server) handleChatRoomLeave(w http.ResponseWriter, r *http.Request) {
	if eng := s.currentEngine(); eng != nil {
		if err := eng.LeaveRoom(r.PostFormValue("account"), r.PostFormValue("room")); err != nil {
			operationError(w)
			return
		}
	}
	redirect(w, r, "/chat")
}

func (s *Server) handleChatRoom(w http.ResponseWriter, r *http.Request) {
	account := r.URL.Query().Get("account")
	room := r.URL.Query().Get("room")
	s.withSession(w, r, func(sess *contour.Session, csrf string) {
		th := sess.Chat().RoomThread(account, room)
		if err := sess.Chat().MarkRead(account, room, s.now()); err != nil {
			operationError(w)
			return
		}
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
			if err := eng.SendRoom(account, room, msgBody); err != nil {
				operationError(w)
				return
			}
		}
	}
	redirect(w, r, roomURL(account, room))
}

func (s *Server) handleChatRoomSubject(w http.ResponseWriter, r *http.Request) {
	account := r.PostFormValue("account")
	room := r.PostFormValue("room")
	if eng := s.currentEngine(); eng != nil {
		if subj := strings.TrimSpace(r.PostFormValue("subject")); subj != "" {
			if err := eng.SetRoomSubject(account, room, subj); err != nil {
				operationError(w)
				return
			}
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
