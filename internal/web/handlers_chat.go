package web

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"html/template"
	"net/http"
	"strconv"
	"strings"

	"foxhole/internal/chat"
	"foxhole/internal/contour"
)

// threadHistoryLimit — сколько последних сообщений рендерим в тред/комнату при
// серверном рендеринге. Держит страницу лёгкой за Tor; более старые сообщения
// остаются в истории (пагинация — отдельная цель).
const threadHistoryLimit = 200

// handleChat рендерит единый экран чата: список слева (контакты/диалоги/комнаты)
// и, если в query задан токен диалога c=<token>, — открытый тред/комнату в основной панели.
// JID собеседника/комнаты в URL не попадает: c — непрозрачный токен сессии (см. convToken).
// No-JS: переключение собеседника = обычная ссылка на /chat?c=<token>.
func (s *Server) handleChat(w http.ResponseWriter, r *http.Request) {
	tok := r.URL.Query().Get("c")
	s.withSession(w, r, func(sess *contour.Session, csrf string) {
		st := sess.Chat()
		vd := viewData{Authed: true, CSRF: csrf, Accounts: st.ListAccounts()}
		// s.engine и токены читаем под s.mu (его держит withSession).
		accID, state, lastErr := s.engine.Status()

		// Открытый диалог/комната восстанавливается из непрозрачного токена c (account+JID хранятся
		// только на сервере — в URL их нет). Неизвестный/пустой токен ⇒ показываем только список.
		account, peer, room := accID, "", ""
		if ref, ok := s.resolveConvLocked(tok); ok {
			if ref.account != "" {
				account = ref.account
			}
			if ref.room {
				room = ref.peer
			} else {
				peer = ref.peer
			}
			vd.ConvToken = tok
		}

		// MarkRead открытой панели должен лечь ДО пересчёта непрочитанного в списке (fillSidebar),
		// иначе открытый тред показал бы устаревший счётчик.
		switch {
		case peer != "":
			vd.Selected, vd.Peer, vd.AccountID = "peer", peer, account
			vd.Thread, vd.HistoryLimited = tailMessages(st.Thread(account, peer))
			_ = st.MarkRead(account, peer, s.now())
			vd.Security = s.engine.SecurityState(account, peer)
		case room != "":
			vd.Selected, vd.Room, vd.AccountID = "room", room, account
			vd.RoomThread, vd.HistoryLimited = tailMessages(st.RoomThread(account, room))
			_ = st.MarkRead(account, room, s.now())
			if rm, ok := st.FindRoom(account, room); ok {
				vd.RoomNick = rm.Nick
			}
			vd.Occupants = s.engine.RoomOccupants(account, room)
			vd.Subject = s.engine.RoomSubject(account, room)
		}

		s.fillSidebar(&vd, st, accID, state, lastErr)
		s.html(w, "chat", vd)
	})
}

// handleChatSearch — поиск по истории чата. POST (а не GET), чтобы поисковый запрос не попадал в
// URL/историю браузера (как и генератор паролей). Рендерит тот же экран чата с результатами в
// основной панели.
func (s *Server) handleChatSearch(w http.ResponseWriter, r *http.Request) {
	query := strings.TrimSpace(r.PostFormValue("q"))
	s.withSession(w, r, func(sess *contour.Session, csrf string) {
		st := sess.Chat()
		vd := viewData{Authed: true, CSRF: csrf, Accounts: st.ListAccounts()}
		accID, state, lastErr := s.engine.Status()
		if query != "" {
			vd.Selected, vd.Query, vd.AccountID = "search", query, accID
			vd.Results, vd.ResultsLimited = s.buildSearchResults(st.Search(accID, query), query)
		}
		s.fillSidebar(&vd, st, accID, state, lastErr)
		s.html(w, "chat", vd)
	})
}

// fillSidebar заполняет список чата слева (контакты/диалоги/комнаты). Каждой строке проставляется
// непрозрачный токен диалога/комнаты, чтобы ссылки вели на /chat?c=<token> без JID в URL.
// Требует удержания s.mu (convTokenLocked + чтение engine).
func (s *Server) fillSidebar(vd *viewData, st *chat.Store, accID string, state chat.ConnState, lastErr error) {
	if state == chat.Connected {
		vd.ActiveAccount = accID
		vd.ConnStatus = state.String()
		vd.Conversations = s.convRows(accID, st.Conversations(accID))
		vd.Contacts = s.contactRows(accID, s.engine.Contacts(accID))
		vd.Pending = s.engine.PendingRequests(accID)
		vd.Rooms = s.roomRows(accID, st.RoomConversations(accID))
	} else if lastErr != nil {
		vd.Error = "соединение: " + lastErr.Error()
	}
}

// convRows/contactRows/roomRows оборачивают доменные строки списка в web-строки с непрозрачным
// токеном диалога/комнаты (для ссылки /chat?c=<token>). Вызываются под s.mu (convTokenLocked).
func (s *Server) convRows(account string, cs []chat.Conversation) []convRow {
	out := make([]convRow, 0, len(cs))
	for _, c := range cs {
		out = append(out, convRow{Conversation: c, Token: s.convTokenLocked(convRef{account: account, peer: c.Peer})})
	}
	return out
}

func (s *Server) contactRows(account string, cs []chat.Contact) []contactRow {
	out := make([]contactRow, 0, len(cs))
	for _, c := range cs {
		out = append(out, contactRow{Contact: c, Token: s.convTokenLocked(convRef{account: account, peer: c.JID})})
	}
	return out
}

func (s *Server) roomRows(account string, rs []chat.RoomConversation) []roomRow {
	out := make([]roomRow, 0, len(rs))
	for _, rc := range rs {
		out = append(out, roomRow{RoomConversation: rc, Token: s.convTokenLocked(convRef{account: account, peer: rc.JID, room: true})})
	}
	return out
}

// tailMessages возвращает хвост из не более threadHistoryLimit сообщений и признак,
// была ли история подрезана.
func tailMessages(msgs []chat.Message) ([]chat.Message, bool) {
	if len(msgs) > threadHistoryLimit {
		return msgs[len(msgs)-threadHistoryLimit:], true
	}
	return msgs, false
}

// searchResultLimit — максимум строк результата поиска на странице (держит страницу лёгкой
// за Tor); при усечении показываем пометку. snippetRadius — сколько символов тела показываем
// по обе стороны от найденного совпадения.
const (
	searchResultLimit = 200
	snippetRadius     = 60
)

// buildSearchResults превращает найденные сообщения в строки для шаблона (ссылка на тред/комнату
// по непрозрачному токену + безопасный подсвеченный сниппет) и подрезает их до searchResultLimit.
// Вызывается под s.mu (convTokenLocked).
func (s *Server) buildSearchResults(msgs []chat.Message, query string) ([]searchResult, bool) {
	limited := false
	if len(msgs) > searchResultLimit {
		msgs = msgs[:searchResultLimit]
		limited = true
	}
	out := make([]searchResult, 0, len(msgs))
	for _, m := range msgs {
		out = append(out, searchResult{
			Room: m.Room, Peer: m.Peer, Nick: m.Nick, Out: m.Out, Time: m.Time,
			URL:     "/chat?c=" + s.convTokenLocked(convRef{account: m.Account, peer: m.Peer, room: m.Room}),
			Snippet: highlightSnippet(m.Body, query),
		})
	}
	return out, limited
}

// highlightSnippet вырезает окно тела вокруг первого совпадения query и возвращает БЕЗОПАСНЫЙ
// HTML: каждая часть экранируется через html/template, само совпадение оборачивается в <mark>.
// Тело сообщения не доверенное, поэтому подсветку строим только так (без inline-стилей/скриптов).
// Совпадение ищем в рунах; если ToLower меняет число рун (редкие юникод-случаи, где длины
// расходятся) — подсветку опускаем и показываем начало тела как есть.
func highlightSnippet(body, query string) template.HTML {
	orig := []rune(body)
	lowBody := []rune(strings.ToLower(body))
	lowQuery := []rune(strings.ToLower(query))
	pos := -1
	if len(lowBody) == len(orig) {
		pos = runeIndex(lowBody, lowQuery)
	}
	if pos < 0 { // совпадение по peer/nick (не по телу) или расхождение длин — без подсветки
		return clipEscape(orig, 0, min(2*snippetRadius, len(orig)))
	}
	start := max(pos-snippetRadius, 0)
	end := min(pos+len(lowQuery)+snippetRadius, len(orig))
	var b strings.Builder
	if start > 0 {
		b.WriteString("…")
	}
	b.WriteString(template.HTMLEscapeString(string(orig[start:pos])))
	b.WriteString("<mark>")
	b.WriteString(template.HTMLEscapeString(string(orig[pos : pos+len(lowQuery)])))
	b.WriteString("</mark>")
	b.WriteString(template.HTMLEscapeString(string(orig[pos+len(lowQuery) : end])))
	if end < len(orig) {
		b.WriteString("…")
	}
	return template.HTML(b.String())
}

// clipEscape экранирует срез рун [start:end] и добавляет «…», если хвост обрезан.
func clipEscape(runes []rune, start, end int) template.HTML {
	s := template.HTMLEscapeString(string(runes[start:end]))
	if end < len(runes) {
		s += "…"
	}
	return template.HTML(s)
}

// runeIndex — индекс первого вхождения needle в hay (в рунах) или -1.
func runeIndex(hay, needle []rune) int {
	if len(needle) == 0 {
		return -1
	}
	for i := 0; i+len(needle) <= len(hay); i++ {
		match := true
		for j := range needle {
			if hay[i+j] != needle[j] {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}

// --- live-обновления (поллинг) ---

// chatEventsResp — ответ live-эндпоинта: новые сообщения открытого треда/комнаты (готовые
// HTML-фрагменты) + метаданные для сайдбара (непрочитанные, presence). Клиент дедуплицирует
// сообщения по data-id, поэтому перекрытие с уже показанными безопасно.
type chatEventsResp struct {
	Last     string         `json:"last"`               // ID последнего сообщения (курсор для следующего запроса)
	Messages []string       `json:"messages,omitempty"` // HTML-фрагменты новых сообщений (уже экранированы сервером)
	Convs    []unreadItem   `json:"convs,omitempty"`    // непрочитанные по 1:1-диалогам
	Rooms    []unreadItem   `json:"rooms,omitempty"`    // непрочитанные по комнатам
	Presence []presenceItem `json:"presence,omitempty"` // онлайн/офлайн контактов
}

type unreadItem struct {
	ID     string `json:"id"` // JID собеседника / комнаты
	Unread int    `json:"unread"`
}

type presenceItem struct {
	JID    string `json:"jid"`
	Online bool   `json:"online"`
}

// handleChatEvents — пассивный live-эндпоинт (см. requireAuthPassive: НЕ продлевает idle-lock).
// Возвращает новые сообщения открытого треда/комнаты после курсора after и сводки для сайдбара.
func (s *Server) handleChatEvents(w http.ResponseWriter, r *http.Request) {
	tok := r.URL.Query().Get("c")
	after := r.URL.Query().Get("after")
	s.withSessionJSON(w, r, func(sess *contour.Session) {
		// Открытый тред/комната — из непрозрачного токена (JID не в URL поллинга).
		var account, target string
		var isRoom bool
		if ref, ok := s.resolveConvLocked(tok); ok {
			account, target, isRoom = ref.account, ref.peer, ref.room
		}
		writeJSON(w, s.buildChatEvents(sess.Chat(), account, target, isRoom, after))
	})
}

// buildChatEvents собирает live-ответ. Вызывается ТОЛЬКО под s.mu (через withSessionJSON):
// удержание мьютекса сериализует чтение store/DEK относительно idle-lock, как и в handleChat.
func (s *Server) buildChatEvents(st *chat.Store, account, target string, isRoom bool, after string) chatEventsResp {
	resp := chatEventsResp{Last: after}
	accID, state, _ := s.engine.Status()
	if target != "" {
		fragName := "msgRow"
		if isRoom {
			fragName = "roomMsgRow"
		}
		hasIncoming := false
		for _, m := range st.MessagesAfter(account, target, isRoom, after, threadHistoryLimit) {
			frag, err := s.tpl.fragment(fragName, m)
			if err != nil {
				continue
			}
			resp.Messages = append(resp.Messages, frag)
			resp.Last = m.ID
			if !m.Out {
				hasIncoming = true
			}
		}
		// Открытый тред/комната прочитаны на момент запроса — как при полной загрузке страницы
		// (handleChat). Store-запись не продлевает сессию (lastSeen не трогается).
		if hasIncoming {
			_ = st.MarkRead(account, target, s.now())
		}
	}
	if state == chat.Connected {
		for _, c := range st.Conversations(accID) {
			resp.Convs = append(resp.Convs, unreadItem{ID: c.Peer, Unread: c.Unread})
		}
		for _, rc := range st.RoomConversations(accID) {
			resp.Rooms = append(resp.Rooms, unreadItem{ID: rc.JID, Unread: rc.Unread})
		}
		for _, ct := range s.engine.Contacts(accID) {
			resp.Presence = append(resp.Presence, presenceItem{JID: ct.JID, Online: ct.Online})
		}
	}
	return resp
}

// wantsJSON — запрос от fetch-клиента (live-режим), а не обычная навигация формой.
func wantsJSON(r *http.Request) bool {
	return r.Header.Get("X-Requested-With") == "fetch" ||
		strings.Contains(r.Header.Get("Accept"), "application/json")
}

func writeJSON(w http.ResponseWriter, v any) { writeJSONStatus(w, http.StatusOK, v) }

func writeJSONStatus(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// handleChatThreadRedirect / handleChatRoomRedirect сохраняют старые закладки
// (/chat/thread, /chat/room) — теперь это part единого экрана /chat?…
func (s *Server) handleChatThreadRedirect(w http.ResponseWriter, r *http.Request) {
	// Старая закладка могла нести JID в query; редиректим (303) на токенизированный /chat?c=…,
	// так что «сырой» URL не остаётся текущим адресом страницы.
	redirect(w, r, s.threadURL(r.URL.Query().Get("account"), r.URL.Query().Get("peer")))
}

func (s *Server) handleChatRoomRedirect(w http.ResponseWriter, r *http.Request) {
	redirect(w, r, s.roomURL(r.URL.Query().Get("account"), r.URL.Query().Get("room")))
}

func (s *Server) handleChatAddAccount(w http.ResponseWriter, r *http.Request) {
	s.withSession(w, r, func(sess *contour.Session, _ string) {
		jid := strings.TrimSpace(r.PostFormValue("jid"))
		if jid == "" {
			redirect(w, r, "/settings")
			return
		}
		port, _ := strconv.Atoi(strings.TrimSpace(r.PostFormValue("port")))
		if _, err := sess.Chat().AddAccount(chat.Account{
			JID:      jid,
			Password: r.PostFormValue("password"),
			Server:   strings.TrimSpace(r.PostFormValue("server")),
			Port:     port,
			UseTor:   true, // сохранённое legacy-поле; сам XMPP transport принудительно использует Tor
		}); err != nil {
			operationError(w)
			return
		}
		redirect(w, r, "/settings")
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
		redirect(w, r, "/settings")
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
	// После успешного подключения ведём сразу в чат — это точка перехода к переписке.
	redirect(w, r, "/chat")
}

func (s *Server) handleChatDisconnect(w http.ResponseWriter, r *http.Request) {
	if eng := s.currentEngine(); eng != nil {
		eng.Disconnect()
	}
	redirect(w, r, "/settings")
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
	redirect(w, r, s.threadURL(account, peer))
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
	redirect(w, r, s.threadURL(account, peer))
}

func (s *Server) handleChatSMPAbort(w http.ResponseWriter, r *http.Request) {
	account := r.PostFormValue("account")
	peer := r.PostFormValue("peer")
	if eng := s.currentEngine(); eng != nil {
		_ = eng.AbortSMP(account, peer)
	}
	redirect(w, r, s.threadURL(account, peer))
}

func (s *Server) handleChatOTRStart(w http.ResponseWriter, r *http.Request) {
	account := r.PostFormValue("account")
	peer := r.PostFormValue("peer")
	if eng := s.currentEngine(); eng != nil {
		_ = eng.StartSecure(account, peer) // ошибка/состояние отразятся на странице треда
	}
	redirect(w, r, s.threadURL(account, peer))
}

func (s *Server) handleChatOTREnd(w http.ResponseWriter, r *http.Request) {
	account := r.PostFormValue("account")
	peer := r.PostFormValue("peer")
	if eng := s.currentEngine(); eng != nil {
		_ = eng.EndSecure(account, peer)
	}
	redirect(w, r, s.threadURL(account, peer))
}

func (s *Server) handleChatSend(w http.ResponseWriter, r *http.Request) {
	eng := s.currentEngine()
	if eng == nil {
		if wantsJSON(r) {
			writeJSONStatus(w, http.StatusUnauthorized, map[string]string{"error": "locked"})
			return
		}
		redirect(w, r, "/")
		return
	}
	account := r.PostFormValue("account")
	peer := r.PostFormValue("peer")
	msgBody := strings.TrimSpace(r.PostFormValue("body"))
	var sendErr error
	if msgBody != "" {
		sendErr = eng.Send(account, peer, msgBody)
	}
	if wantsJSON(r) {
		s.respondChatSend(w, r, account, peer, false, sendErr)
		return
	}
	if sendErr != nil {
		operationError(w)
		return
	}
	redirect(w, r, s.threadURL(account, peer))
}

// respondChatSend отвечает fetch-клиенту (JS-режим) на отправку. При ошибке — JSON с текстом;
// иначе — тот же live-ответ, что и у поллинга: сообщения после курсора after (включая только
// что отправленное исходящее и любые входящие, пришедшие тем временем). Клиент их дозаписывает,
// дедуплицируя по data-id, поэтому оптимистичного дубля не возникает. Требует s.mu → withSessionJSON.
func (s *Server) respondChatSend(w http.ResponseWriter, r *http.Request, account, target string, isRoom bool, sendErr error) {
	if sendErr != nil {
		writeJSONStatus(w, http.StatusBadGateway, map[string]string{"error": sendErr.Error()})
		return
	}
	after := r.PostFormValue("after")
	s.withSessionJSON(w, r, func(sess *contour.Session) {
		writeJSON(w, s.buildChatEvents(sess.Chat(), account, target, isRoom, after))
	})
}

func (s *Server) handleChatStart(w http.ResponseWriter, r *http.Request) {
	account := r.PostFormValue("account")
	peer := strings.TrimSpace(r.PostFormValue("peer"))
	if peer == "" {
		redirect(w, r, "/chat")
		return
	}
	redirect(w, r, s.threadURL(account, peer))
}

// --- групповые чаты (MUC) ---

func (s *Server) handleChatRoomJoin(w http.ResponseWriter, r *http.Request) {
	account := r.PostFormValue("account")
	room := strings.TrimSpace(r.PostFormValue("room"))
	nick := strings.TrimSpace(r.PostFormValue("nick"))
	if eng := s.currentEngine(); eng != nil && room != "" {
		if err := eng.JoinRoom(account, room, nick); err != nil {
			operationError(w)
			return
		}
		redirect(w, r, s.roomURL(account, room))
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

func (s *Server) handleChatRoomSend(w http.ResponseWriter, r *http.Request) {
	account := r.PostFormValue("account")
	room := r.PostFormValue("room")
	eng := s.currentEngine()
	if eng == nil {
		if wantsJSON(r) {
			writeJSONStatus(w, http.StatusUnauthorized, map[string]string{"error": "locked"})
			return
		}
		redirect(w, r, "/")
		return
	}
	var sendErr error
	if msgBody := strings.TrimSpace(r.PostFormValue("body")); msgBody != "" {
		sendErr = eng.SendRoom(account, room, msgBody)
	}
	if wantsJSON(r) {
		s.respondChatSend(w, r, account, room, true, sendErr)
		return
	}
	if sendErr != nil {
		operationError(w)
		return
	}
	redirect(w, r, s.roomURL(account, room))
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
	redirect(w, r, s.roomURL(account, room))
}

// --- непрозрачные токены диалогов/комнат (JID не в URL) ---

// convRef — на что указывает токен диалога: учётка (уже непрозрачный ID) + bare JID собеседника
// или комнаты. Сам JID держим только на сервере; в URL идёт лишь случайный токен.
type convRef struct {
	account string // ID учётки
	peer    string // bare JID собеседника (1:1) или комнаты (MUC)
	room    bool   // true ⇒ peer — это JID комнаты
}

func convKey(r convRef) string {
	kind := "p"
	if r.room {
		kind = "r"
	}
	return kind + "|" + r.account + "|" + strings.ToLower(r.peer)
}

// convTokenLocked возвращает стабильный в пределах сессии непрозрачный токен для диалога/комнаты,
// создавая его при первом обращении. Требует удержания s.mu (вызывается из хендлеров под withSession).
func (s *Server) convTokenLocked(r convRef) string {
	if r.peer == "" {
		return ""
	}
	if s.convTok == nil {
		s.convTok = map[string]convRef{}
	}
	if s.convByKey == nil {
		s.convByKey = map[string]string{}
	}
	k := convKey(r)
	if tok, ok := s.convByKey[k]; ok {
		return tok
	}
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand failed: " + err.Error())
	}
	tok := hex.EncodeToString(b)
	s.convTok[tok] = r
	s.convByKey[k] = tok
	return tok
}

// resolveConvLocked отображает токен обратно в диалог/комнату. Требует удержания s.mu.
func (s *Server) resolveConvLocked(tok string) (convRef, bool) {
	if tok == "" || s.convTok == nil {
		return convRef{}, false
	}
	r, ok := s.convTok[tok]
	return r, ok
}

// convToken/resolveConv — варианты с самостоятельным захватом s.mu, для хендлеров, которые
// работают через currentEngine и НЕ держат s.mu (например, построение Location после POST).
func (s *Server) convToken(r convRef) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.convTokenLocked(r)
}

// threadURL/roomURL строят навигационный URL диалога/комнаты по непрозрачному токену. JID в URL
// не попадает (история браузера, адресная строка, логи). Пустой собеседник ⇒ просто /chat.
func (s *Server) threadURL(account, peer string) string {
	tok := s.convToken(convRef{account: account, peer: peer})
	if tok == "" {
		return "/chat"
	}
	return "/chat?c=" + tok
}

func (s *Server) roomURL(account, room string) string {
	tok := s.convToken(convRef{account: account, peer: room, room: true})
	if tok == "" {
		return "/chat"
	}
	return "/chat?c=" + tok
}
