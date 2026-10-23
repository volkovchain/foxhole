// Package web реализует web-UI Foxhole — однопользовательский сервис, рассчитанный на
// публикацию как Tor hidden service и доступ из Tor Browser. UI server-rendered; внутри
// разблокированного контура есть self-hosted progressive enhancement, а auth-пути остаются без JS.
// Сессия использует idle-lock и stateful-backoff. Duress-вход уничтожает реальный контур и
// открывает подставной (см. internal/contour).
package web

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"log"
	"net/http"
	"sync"
	"time"

	"foxhole/internal/chat"
	"foxhole/internal/chat/otr"
	"foxhole/internal/contour"
	"foxhole/internal/reminder"
	"foxhole/internal/wallet"
	"foxhole/internal/wallet/btc"
)

const (
	cookieName     = "foxhole_session"
	maxRequestBody = 1 << 20 // 1 MiB для каждой изменяющей состояние формы
)

// Config — настройки сервера.
type Config struct {
	Contour     *contour.Contour
	IdleTimeout time.Duration
	// Now переопределяет источник времени (для тестов). nil → time.Now.
	Now func() time.Time
	// ChatTransport — фабрика транспорта XMPP. nil → loopback (демо/тесты без сервера).
	ChatTransport chat.TransportFactory
	// EnableOTR оборачивает транспорт чата слоем E2E-шифрования OTRv3. Включается для
	// реального XMPP; для loopback (эхо) бессмысленно и должно быть выключено.
	EnableOTR bool
	// RotationLead — насколько заранее предупреждать о «скоро-просроченных» записях сейфа.
	// <=0 → 7 дней.
	RotationLead time.Duration
	// RotationRepeat — минимальный интервал между повторными напоминаниями об одной и той же
	// записи (антиспам). <=0 → 24 часа.
	RotationRepeat time.Duration
	// RotationNotifyXMPP — помимо локальной записи в чат-тред «с собой» дублировать напоминание
	// по XMPP на собственный JID (плейнтекст, в обход OTR — тело минимально, без секретов).
	// По умолчанию false: напоминание остаётся только локально (не покидает контур).
	RotationNotifyXMPP bool
	// WalletChainFactory строит chain-бэкенд BTC-кошелька для заданной сети. nil → offline
	// (адреса приёма работают, баланс недоступен). Боевой neutrino-бэкенд — только через явный
	// opt-in демона (EXPERIMENTAL, поверх Tor).
	WalletChainFactory WalletChainFactory
	// MoneroRPCAddr — адрес monero-wallet-rpc (loopback host:port). Пусто ⇒ XMR-кошелёк отключён.
	// User/Pass — опциональная HTTP-digest-аутентификация (--rpc-login).
	MoneroRPCAddr string
	MoneroRPCUser string
	MoneroRPCPass string
}

// WalletChainFactory строит chain-бэкенд для сети net. nil-фабрика ⇒ offline-бэкенд.
type WalletChainFactory func(net btc.Network) (btc.Chain, error)

// Server — однопользовательский web-сервер контура.
type Server struct {
	contour     *contour.Contour
	idleTimeout time.Duration
	now         func() time.Time
	tpl         *templateSet
	chatFactory chat.TransportFactory
	enableOTR   bool

	rotationLead   time.Duration
	rotationRepeat time.Duration
	rotationNotify bool

	walletChainFactory WalletChainFactory
	moneroRPCAddr      string
	moneroRPCUser      string
	moneroRPCPass      string

	loginMu   sync.Mutex // сериализует Argon2id/backoff: одновременно выполняется только один login
	lifecycle sync.Mutex // сериализует establish/lock и ожидание сетевых операций
	mu        sync.Mutex
	opWG      sync.WaitGroup
	locking   bool
	sessCtx   context.Context
	sessStop  context.CancelFunc
	sess      *contour.Session
	engine    *chat.Engine
	btcSvc    *wallet.BTCService // BTC-кошелёк текущей сессии (nil, если не сконфигурирован)
	xmrSvc    *wallet.XMRService // XMR-кошелёк текущей сессии (nil, если RPC не задан/не открыт)
	token     string             // значение сессионной cookie
	csrf      string
	lastSeen  time.Time
	failCount int
	lockUntil time.Time
	preAuth   string               // synchronizer token для /setup и /login до появления сессии
	reminded  map[string]time.Time // ID записи сейфа → время последнего напоминания о ротации

	// convTok/convByKey — непрозрачные токены диалогов/комнат текущей сессии. JID собеседника
	// или комнаты НЕ должен попадать в URL (история браузера, адресная строка, логи), поэтому
	// навигация чата идёт по /chat?c=<token>, а токен резолвится в JID только на сервере.
	// Токен случаен и живёт лишь в пределах разблокированной сессии: после lock/logout ссылки
	// в истории становятся мёртвыми и несвязываемыми с контактом. См. handlers_chat.go.
	convTok   map[string]convRef // токен → диалог/комната
	convByKey map[string]string  // ключ (kind|account|jid) → токен (стабильность токена в сессии)
}

// NewServer создаёт сервер. IdleTimeout<=0 → 15 минут.
func NewServer(cfg Config) *Server {
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	idle := cfg.IdleTimeout
	if idle <= 0 {
		idle = 15 * time.Minute
	}
	factory := cfg.ChatTransport
	if factory == nil {
		factory = chat.NewLoopbackTransport // демо/тесты без XMPP-сервера
	}
	lead := cfg.RotationLead
	if lead <= 0 {
		lead = 7 * 24 * time.Hour
	}
	repeat := cfg.RotationRepeat
	if repeat <= 0 {
		repeat = 24 * time.Hour
	}
	return &Server{
		contour:            cfg.Contour,
		idleTimeout:        idle,
		now:                now,
		tpl:                parseTemplates(),
		chatFactory:        factory,
		enableOTR:          cfg.EnableOTR,
		rotationLead:       lead,
		rotationRepeat:     repeat,
		rotationNotify:     cfg.RotationNotifyXMPP,
		walletChainFactory: cfg.WalletChainFactory,
		moneroRPCAddr:      cfg.MoneroRPCAddr,
		moneroRPCUser:      cfg.MoneroRPCUser,
		moneroRPCPass:      cfg.MoneroRPCPass,
		preAuth:            randToken(),
		reminded:           map[string]time.Time{},
		convTok:            map[string]convRef{},
		convByKey:          map[string]string{},
	}
}

// Handler возвращает корневой http.Handler с маршрутами и middleware безопасности.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /style.css", s.handleStyle)
	mux.HandleFunc("GET /app.js", s.handleAppJS)
	mux.HandleFunc("GET /{$}", s.handleRoot)
	mux.HandleFunc("POST /setup", s.handleSetup)
	mux.HandleFunc("POST /login", s.handleLogin)
	mux.HandleFunc("POST /logout", s.requireAuth(s.handleLogout))

	mux.HandleFunc("GET /groups", s.requireAuth(s.handleGroups))
	mux.HandleFunc("POST /groups/save", s.requireAuth(s.handleGroupSave))
	mux.HandleFunc("POST /groups/delete", s.requireAuth(s.handleGroupDelete))
	mux.HandleFunc("POST /wallet/search", s.requireAuth(s.handleWalletOverview))
	mux.HandleFunc("POST /wallet/{kind}/labels", s.requireAuth(s.handleWalletLabels))

	mux.HandleFunc("GET /vault", s.requireAuth(s.handleList))
	mux.HandleFunc("POST /vault/search", s.requireAuth(s.handleListSearch)) // поиск/фильтр — POST (не в URL)
	mux.HandleFunc("GET /vault/new", s.requireAuth(s.handleNewForm))
	mux.HandleFunc("POST /vault/new", s.requireAuth(s.handleCreate))
	mux.HandleFunc("POST /vault/gen", s.requireAuth(s.handleGenerate))
	mux.HandleFunc("GET /vault/{id}", s.requireAuth(s.handleView))
	mux.HandleFunc("GET /vault/{id}/edit", s.requireAuth(s.handleEditForm))
	mux.HandleFunc("POST /vault/{id}/edit", s.requireAuth(s.handleUpdate))
	mux.HandleFunc("POST /vault/{id}/delete", s.requireAuth(s.handleDelete))
	mux.HandleFunc("POST /vault/{id}/rotate", s.requireAuth(s.handleRotate))

	mux.HandleFunc("GET /links", s.requireAuth(s.handleLinksList))
	mux.HandleFunc("POST /links/search", s.requireAuth(s.handleLinksSearch)) // поиск/фильтр — POST (не в URL)
	mux.HandleFunc("GET /links/new", s.requireAuth(s.handleLinksNewForm))
	mux.HandleFunc("POST /links/new", s.requireAuth(s.handleLinksCreate))
	mux.HandleFunc("GET /links/{id}/edit", s.requireAuth(s.handleLinksEditForm))
	mux.HandleFunc("POST /links/{id}/edit", s.requireAuth(s.handleLinksUpdate))
	mux.HandleFunc("POST /links/{id}/delete", s.requireAuth(s.handleLinksDelete))

	mux.HandleFunc("GET /nick", s.requireAuth(s.handleNickForm))
	mux.HandleFunc("POST /nick/gen", s.requireAuth(s.handleNickGen))

	// Раздел «Кошелёк»: обзор-список → отдельная страница каждого кошелька → отдельный поток
	// создания/импорта. Показ сид-фразы — за повторным вводом пароля входа (re-auth).
	mux.HandleFunc("GET /wallet", s.requireAuth(s.handleWalletOverview))
	// BTC
	mux.HandleFunc("GET /wallet/btc", s.requireAuth(s.handleWalletBTC))
	mux.HandleFunc("GET /wallet/btc/setup", s.requireAuth(s.handleWalletBTCSetupForm))
	mux.HandleFunc("POST /wallet/btc/setup", s.requireAuth(s.handleWalletBTCSetup))
	mux.HandleFunc("POST /wallet/btc/receive", s.requireAuth(s.handleWalletBTCNewAddress))
	mux.HandleFunc("POST /wallet/btc/send", s.requireAuth(s.handleWalletBTCSendPreview))
	mux.HandleFunc("POST /wallet/btc/send/confirm", s.requireAuth(s.handleWalletBTCSendConfirm))
	mux.HandleFunc("GET /wallet/btc/seed", s.requireAuth(s.handleWalletBTCSeedForm))
	mux.HandleFunc("POST /wallet/btc/seed", s.requireAuth(s.handleWalletBTCSeedReveal))
	// XMR
	mux.HandleFunc("GET /wallet/xmr", s.requireAuth(s.handleWalletXMR))
	mux.HandleFunc("GET /wallet/xmr/setup", s.requireAuth(s.handleWalletXMRSetupForm))
	mux.HandleFunc("POST /wallet/xmr/setup", s.requireAuth(s.handleWalletXMRSetup))
	mux.HandleFunc("POST /wallet/xmr/receive", s.requireAuth(s.handleWalletXMRNewAddress))
	mux.HandleFunc("POST /wallet/xmr/send", s.requireAuth(s.handleWalletXMRSendPreview))
	mux.HandleFunc("POST /wallet/xmr/send/confirm", s.requireAuth(s.handleWalletXMRSendConfirm))
	mux.HandleFunc("GET /wallet/xmr/seed", s.requireAuth(s.handleWalletXMRSeedForm))
	mux.HandleFunc("POST /wallet/xmr/seed", s.requireAuth(s.handleWalletXMRSeedReveal))

	mux.HandleFunc("GET /settings", s.requireAuth(s.handleSettings))
	mux.HandleFunc("POST /settings/passwd", s.requireAuth(s.handlePasswd))
	mux.HandleFunc("POST /settings/duress", s.requireAuth(s.handleSetDuress))

	// Подставной (decoy) контур: управление только из обычной сессии (в duress-сессии хендлеры
	// отдают 404). Под requireAuth — валидная сессия + CSRF на POST.
	mux.HandleFunc("GET /decoy", s.requireAuth(s.handleDecoy))
	mux.HandleFunc("POST /decoy/enable", s.requireAuth(s.handleDecoyEnable))
	mux.HandleFunc("POST /decoy/new", s.requireAuth(s.handleDecoyCreate))
	mux.HandleFunc("POST /decoy/{id}/delete", s.requireAuth(s.handleDecoyDelete))

	mux.HandleFunc("GET /chat", s.requireAuth(s.handleChat))
	mux.HandleFunc("POST /chat/search", s.requireAuth(s.handleChatSearch)) // поиск по истории — POST (не в URL)
	// Live-обновления треда/комнаты: пассивный поллинг лёгкого JSON-эндпоинта.
	// НЕ через requireAuth — пассивная проверка сессии НЕ продлевает idle-lock (см. ниже).
	mux.HandleFunc("GET /chat/events", s.requireAuthPassive(s.handleChatEvents))
	mux.HandleFunc("POST /chat/account", s.requireAuth(s.handleChatAddAccount))
	mux.HandleFunc("POST /chat/account/delete", s.requireAuth(s.handleChatDeleteAccount))
	mux.HandleFunc("POST /chat/connect", s.requireAuth(s.handleChatConnect))
	mux.HandleFunc("POST /chat/disconnect", s.requireAuth(s.handleChatDisconnect))
	mux.HandleFunc("GET /chat/thread", s.requireAuth(s.handleChatThreadRedirect)) // legacy → /chat?…
	mux.HandleFunc("POST /chat/send", s.requireAuth(s.handleChatSend))
	mux.HandleFunc("POST /chat/start", s.requireAuth(s.handleChatStart))
	mux.HandleFunc("POST /chat/otr/start", s.requireAuth(s.handleChatOTRStart))
	mux.HandleFunc("POST /chat/otr/end", s.requireAuth(s.handleChatOTREnd))
	mux.HandleFunc("POST /chat/otr/smp/start", s.requireAuth(s.handleChatSMPStart))
	mux.HandleFunc("POST /chat/otr/smp/answer", s.requireAuth(s.handleChatSMPAnswer))
	mux.HandleFunc("POST /chat/otr/smp/abort", s.requireAuth(s.handleChatSMPAbort))
	mux.HandleFunc("POST /chat/contact/add", s.requireAuth(s.handleChatContactAdd))
	mux.HandleFunc("POST /chat/contact/remove", s.requireAuth(s.handleChatContactRemove))
	mux.HandleFunc("POST /chat/contact/approve", s.requireAuth(s.handleChatContactApprove))
	mux.HandleFunc("POST /chat/contact/deny", s.requireAuth(s.handleChatContactDeny))

	mux.HandleFunc("GET /chat/room", s.requireAuth(s.handleChatRoomRedirect)) // legacy → /chat?…
	mux.HandleFunc("POST /chat/room/join", s.requireAuth(s.handleChatRoomJoin))
	mux.HandleFunc("POST /chat/room/leave", s.requireAuth(s.handleChatRoomLeave))
	mux.HandleFunc("POST /chat/room/send", s.requireAuth(s.handleChatRoomSend))
	mux.HandleFunc("POST /chat/room/subject", s.requireAuth(s.handleChatRoomSubject))

	return s.securityHeaders(limitRequestBody(mux))
}

// MaybeLock закрывает сессию, если истёк idle-timeout. Вызывается фоновым тикером демона.
func (s *Server) MaybeLock() {
	s.mu.Lock()
	expired := s.sess != nil && s.now().Sub(s.lastSeen) > s.idleTimeout
	s.mu.Unlock()
	if expired {
		s.Lock()
	}
}

// Lock немедленно закрывает сессию (например, при остановке демона).
func (s *Server) Lock() {
	s.lifecycle.Lock()
	defer s.lifecycle.Unlock()

	s.mu.Lock()
	if s.sess == nil {
		s.mu.Unlock()
		return
	}
	s.locking = true
	if s.sessStop != nil {
		s.sessStop()
	}
	s.mu.Unlock()

	// После locking=true новые операции не входят. Текущие RPC получают отмену и обязаны
	// завершиться до уничтожения DEK.
	s.opWG.Wait()

	s.mu.Lock()
	xmrSvc := s.xmrSvc
	s.xmrSvc = nil
	s.mu.Unlock()
	if xmrSvc != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if err := xmrSvc.WithContext(ctx).Stop(); err != nil {
			log.Printf("wallet/xmr: close_wallet при блокировке: %v", err)
		}
		cancel()
	}

	s.mu.Lock()
	s.lockLocked()
	s.locking = false
	s.mu.Unlock()
}

// CheckRotations ищет в сейфе просроченные/скоро-просроченные записи и, если есть новые (с учётом
// антиспам-интервала RotationRepeat), пишет напоминание в чат-тред «с собой» и — при включённом
// RotationNotifyXMPP — дублирует его по XMPP на собственный JID. Вызывается фоновым тикером демона.
//
// Работает только при разблокированной сессии С ПОДКЛЮЧЁННОЙ учёткой: пока контур заблокирован,
// DEK недоступен и сейф не прочитать в принципе; без активной учётки некому слать и не на чей
// JID записывать тред. Это осознанное ограничение — напоминания приходят, пока владелец на связи.
func (s *Server) CheckRotations() {
	s.mu.Lock()
	if s.sess == nil || s.engine == nil {
		s.mu.Unlock()
		return
	}
	accID, state, _ := s.engine.Status()
	if state != chat.Connected {
		s.mu.Unlock()
		return
	}
	acc, ok := s.sess.Chat().FindAccount(accID)
	if !ok {
		s.mu.Unlock()
		return
	}
	now := s.now()
	items := reminder.Select(s.sess.Vault().List(), now, s.rotationLead)
	fresh := items[:0:0]
	for _, it := range items {
		if last, seen := s.reminded[it.ID]; seen && now.Sub(last) < s.rotationRepeat {
			continue // об этой записи недавно уже напоминали
		}
		fresh = append(fresh, it)
	}
	if len(fresh) == 0 {
		s.mu.Unlock()
		return
	}
	body := reminder.Format(fresh)
	// Локально — всегда: напоминание появляется как входящее в треде «с собой» (под DEK,
	// видно в web-UI, попадает под duress crypto-erase вместе со всем chat.dat).
	_, _ = s.sess.Chat().AppendIncoming(accID, acc.JID, body, now)
	for _, it := range fresh {
		s.reminded[it.ID] = now
	}
	eng := s.engine
	notify := s.rotationNotify
	s.mu.Unlock()

	// Сетевой путь — опционально и ВНЕ s.mu (NotifySelf делает сетевой round-trip, держать под
	// общим мьютексом нельзя). Плейнтекст в обход OTR; тело уже минимально (только названия).
	if notify {
		_ = eng.NotifySelf(accID, body)
	}
}

// --- middleware ---

func limitRequestBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodPatch {
			r.Body = http.MaxBytesReader(w, r.Body, maxRequestBody)
			if err := r.ParseForm(); err != nil {
				var tooLarge *http.MaxBytesError
				if errors.As(err, &tooLarge) {
					http.Error(w, "тело запроса слишком большое", http.StatusRequestEntityTooLarge)
				} else {
					http.Error(w, "неверное тело запроса", http.StatusBadRequest)
				}
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		// default-src 'none' запрещает в т.ч. любой JavaScript; стили — только свои.
		// Внутри контура (сейф, ссылки, чат) CSP ослаблена до script-src/connect-src 'self'
		// (свой self-hosted /app.js + fetch на свой origin): live-обновления чата, генерация
		// пароля и копирование в буфер. Никакого inline и никаких внешних origin — всё
		// self-contained (go:embed). Критичный путь входа (страница `/`, POST /login, /setup:
		// ввод паролей до открытия контура) остаётся со строгим default-src 'none' без скриптов
		// как defense-in-depth. Явное решение владельца ослабить JS-политику (см. docs).
		csp := "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
		switch r.URL.Path {
		case "/", "/login", "/setup":
			csp = "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
		}
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Cache-Control", "no-store")
		h.Set("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
		next.ServeHTTP(w, r)
	})
}

// requireAuth гейтит хендлер: валидная сессия + CSRF на POST.
func (s *Server) requireAuth(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.sessionValid(r) {
			redirect(w, r, "/")
			return
		}
		if r.Method == http.MethodPost && !s.checkCSRF(r) {
			http.Error(w, "недействительный CSRF-токен", http.StatusForbidden)
			return
		}
		h(w, r)
	}
}

// requireAuthPassive гейтит live-GET-эндпоинт по пассивной проверке сессии (не продлевает
// idle-lock). При заблокированной/истёкшей сессии отвечает 401 JSON, а НЕ 303-redirect —
// чтобы fetch-клиент распознал блокировку и сам ушёл на страницу входа (так idle-lock и
// проявляется в UI при открытой вкладке чата). CSRF не проверяется: это read-only GET.
func (s *Server) requireAuthPassive(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.sessionValidPassive(r) {
			writeJSONStatus(w, http.StatusUnauthorized, map[string]string{"error": "locked"})
			return
		}
		h(w, r)
	}
}

// sessionValid проверяет cookie и idle-timeout; при успехе обновляет lastSeen.
func (s *Server) sessionValid(r *http.Request) bool {
	s.mu.Lock()
	if s.sess == nil || s.locking {
		s.mu.Unlock()
		return false
	}
	if s.now().Sub(s.lastSeen) > s.idleTimeout {
		s.mu.Unlock()
		s.Lock()
		return false
	}
	c, err := r.Cookie(cookieName)
	if err != nil || subtle.ConstantTimeCompare([]byte(c.Value), []byte(s.token)) != 1 {
		s.mu.Unlock()
		return false
	}
	s.lastSeen = s.now()
	s.mu.Unlock()
	return true
}

// sessionValidPassive — как sessionValid, но НЕ продлевает сессию (не двигает lastSeen).
// Для фоновых live-запросов (поллинг входящих): пассивная активность НЕ должна считаться
// активностью владельца, иначе открытая вкладка чата держала бы контур разблокированным
// вечно и idle-lock никогда бы не сработал — дыра для anti-coercion инструмента. Истечение
// idle по-прежнему проверяется и лочит сессию (тогда поллинг получит 401 и уведёт на вход).
func (s *Server) sessionValidPassive(r *http.Request) bool {
	s.mu.Lock()
	if s.sess == nil || s.locking {
		s.mu.Unlock()
		return false
	}
	if s.now().Sub(s.lastSeen) > s.idleTimeout {
		s.mu.Unlock()
		s.Lock()
		return false
	}
	c, err := r.Cookie(cookieName)
	if err != nil || subtle.ConstantTimeCompare([]byte(c.Value), []byte(s.token)) != 1 {
		s.mu.Unlock()
		return false
	}
	s.mu.Unlock()
	return true
}

func (s *Server) checkCSRF(r *http.Request) bool {
	s.mu.Lock()
	want := s.csrf
	s.mu.Unlock()
	got := r.PostFormValue("csrf")
	return want != "" && subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

func (s *Server) checkPreAuthCSRF(r *http.Request) bool {
	s.mu.Lock()
	want := s.preAuth
	s.mu.Unlock()
	got := r.PostFormValue("csrf")
	return want != "" && subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

func (s *Server) preAuthCSRF() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.preAuth
}

func (s *Server) rotatePreAuthCSRFLocked() {
	s.preAuth = randToken()
}

// --- управление сессией (требует удержания s.mu, кроме отмеченных) ---

// establishLocked заменяет текущую сессию новой и выставляет токены. Держит s.mu.
func (s *Server) establishLocked(sess *contour.Session) {
	if s.engine != nil {
		s.engine.Disconnect() // дождаться горутин до закрытия старой сессии (DEK)
		s.engine = nil
	}
	if s.sess != nil {
		s.sess.Close()
	}
	s.sess = sess
	s.sessCtx, s.sessStop = context.WithCancel(context.Background())
	s.locking = false
	factory := s.chatFactory
	if s.enableOTR {
		// OTR-ключ учётки хранится в chat.Store сессии (под DEK → под duress crypto-erase).
		factory = otr.Factory(factory, sess.Chat())
	}
	s.engine = chat.NewEngine(sess.Chat(), factory)
	s.startWalletLocked() // поднять BTC-кошелёк сессии, если сконфигурирован
	s.startXMRLocked()    // открыть XMR-кошелёк (monero-wallet-rpc), если сконфигурирован
	s.token = randToken()
	s.csrf = randToken()
	s.lastSeen = s.now()
	s.failCount = 0
	s.lockUntil = time.Time{}
	s.reminded = map[string]time.Time{} // новая сессия — напоминания считаются заново
	s.convTok = map[string]convRef{}    // и новые токены диалогов (старые из истории мертвы)
	s.convByKey = map[string]string{}
}

func (s *Server) lockLocked() {
	// Сначала разрываем XMPP и дожидаемся горутин — только потом затираем DEK сессии,
	// иначе движок мог бы обратиться к освобождённому DEK (см. chat.Engine.Disconnect).
	if s.engine != nil {
		s.engine.Disconnect()
		s.engine = nil
	}
	// Останавливаем chain-клиент кошелька до затирания DEK: горячие ключи и сетевой доступ
	// не должны переживать сессию (docs/02 §5.1).
	if s.btcSvc != nil {
		_ = s.btcSvc.Stop()
		s.btcSvc = nil
	}
	// Lock останавливает XMR вне s.mu после завершения отменяемых операций.
	if s.sess != nil {
		s.sess.Close()
		s.sess = nil
	}
	s.token = ""
	s.csrf = ""
	s.sessCtx = nil
	s.sessStop = nil
	s.reminded = map[string]time.Time{}
	s.convTok = nil // токены диалогов не переживают сессию (JID-ссылки становятся мёртвыми)
	s.convByKey = nil
}

// currentEngine возвращает активный движок чата (или nil, если сессия закрыта).
func (s *Server) currentEngine() *chat.Engine {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.engine
}

// withSession выполняет fn с живой сессией и текущим CSRF-токеном под s.mu. Если сессии
// нет — редиректит на корень. Удержание s.mu на время запроса сериализует работу с vault
// и его DEK относительно idle-lock (single-owner, конкуренция низкая).
func (s *Server) withSession(w http.ResponseWriter, r *http.Request, fn func(*contour.Session, string)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sess == nil || s.locking {
		redirect(w, r, "/")
		return
	}
	fn(s.sess, s.csrf)
}

// withXMROperation арендует текущую сессию, не удерживая s.mu во время network I/O. Lock помечает
// сессию закрывающейся, отменяет ctx и ждёт все аренды до уничтожения DEK.
func (s *Server) withXMROperation(w http.ResponseWriter, r *http.Request, fn func(*contour.Session, string, *wallet.XMRService, context.Context)) {
	s.mu.Lock()
	if s.sess == nil || s.locking {
		s.mu.Unlock()
		redirect(w, r, "/")
		return
	}
	sess, csrf, svc, sessionCtx := s.sess, s.csrf, s.xmrSvc, s.sessCtx
	s.opWG.Add(1)
	s.mu.Unlock()
	defer s.opWG.Done()

	ctx, cancel := context.WithCancel(r.Context())
	stop := context.AfterFunc(sessionCtx, cancel)
	defer func() {
		stop()
		cancel()
	}()
	if svc != nil {
		svc = svc.WithContext(ctx)
	}
	fn(sess, csrf, svc, ctx)
}

// withSessionJSON — вариант withSession для JSON-эндпоинтов: держит s.mu на время fn
// (сериализует доступ к store/DEK относительно idle-lock, как withSession), но при
// отсутствии сессии отвечает 401 JSON вместо redirect. lastSeen не трогает.
func (s *Server) withSessionJSON(w http.ResponseWriter, _ *http.Request, fn func(*contour.Session)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sess == nil {
		writeJSONStatus(w, http.StatusUnauthorized, map[string]string{"error": "locked"})
		return
	}
	fn(s.sess)
}

// --- helpers ---

func (s *Server) html(w http.ResponseWriter, page string, data viewData) {
	if data.Now.IsZero() {
		data.Now = s.now()
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.tpl.render(w, page, data); err != nil {
		http.Error(w, "ошибка рендеринга", http.StatusInternalServerError)
	}
}

func (s *Server) handleStyle(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	_, _ = w.Write(styleCSS)
}

// handleAppJS отдаёт встроенный (go:embed) клиентский скрипт live-обновлений чата. Только
// self-hosted, без CDN. Скрипт подключается лишь на экране чата (см. templates/chat.html) и
// не влияет на страницы, работающие вовсе без JS (вход, сейф).
func (s *Server) handleAppJS(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	_, _ = w.Write(appJS)
}

func redirect(w http.ResponseWriter, r *http.Request, to string) {
	http.Redirect(w, r, to, http.StatusSeeOther)
}

func operationError(w http.ResponseWriter) {
	http.Error(w, "операция не выполнена; данные не были сохранены", http.StatusInternalServerError)
}

func randToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand failed: " + err.Error())
	}
	return hex.EncodeToString(b)
}
