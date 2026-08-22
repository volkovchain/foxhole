package web

import (
	"html/template"
	"log"
	"net/http"
	"strconv"
	"strings"

	"foxhole/internal/contour"
	"foxhole/internal/crypto"
	"foxhole/internal/wallet"
	"foxhole/internal/wallet/xmr"
)

// xmrView — модель страницы XMR-кошелька (детали / setup / показ сида / подтверждение отправки).
type xmrView struct {
	Available  bool // задан monero-wallet-rpc (иначе — раздел недоступен)
	Configured bool // кошелёк настроен в Store
	Opened     bool // кошелёк открыт на ноде (xmrSvc активен)
	Networks   []string
	Network    string

	Balance     string // разблокированный баланс, XMR
	Total       string // общий баланс, XMR
	ReceiveAddr string
	ReceiveQR   template.HTML
	History     []xmrTxnRow

	Confirm      *xmrSendConfirm // != nil ⇒ экран подтверждения отправки
	Setup        bool            // ⇒ форма создания/импорта
	SeedForm     bool            // ⇒ форма повторного ввода пароля для показа сида
	ShowMnemonic string          // 25-словный сид: один раз после создания ЛИБО после re-auth
	Err          string          // ошибка RPC (нода недоступна) — показать, не роняя страницу
}

type xmrTxnRow struct {
	TxID          string
	Amount        string
	Incoming      bool
	Confirmations uint64
}

type xmrSendConfirm struct {
	To         string
	AmountXMR  string
	AmountPico uint64
}

// startXMRLocked открывает XMR-кошелёк на monero-wallet-rpc, если он сконфигурирован.
func (s *Server) startXMRLocked() {
	s.xmrSvc = nil
	if s.moneroRPCAddr == "" || s.sess == nil || !s.sess.Wallet().HasXMR() {
		return
	}
	rpc := xmr.NewClient(s.moneroRPCAddr, s.moneroRPCUser, s.moneroRPCPass)
	svc := wallet.NewXMRService(s.sess.Wallet(), rpc)
	if err := svc.Start(); err != nil {
		log.Printf("wallet/xmr: open_wallet: %v", err) // без секретов
		return
	}
	s.xmrSvc = svc
}

// --- обзор ---

func (s *Server) xmrSummaryLocked(sess *contour.Session) walletSummary {
	if s.moneroRPCAddr == "" {
		return walletSummary{Available: false, Status: "нода не настроена (monero-wallet-rpc)"}
	}
	sum := walletSummary{Available: true, Link: "/wallet/xmr/setup", Status: "не настроен"}
	if !sess.Wallet().HasXMR() {
		return sum
	}
	sum.Configured = true
	sum.Link = "/wallet/xmr"
	if xw, err := sess.Wallet().XMR(); err == nil {
		sum.Network = xw.Network
	}
	if s.xmrSvc == nil {
		sum.Status = "не открыт (нода недоступна?)"
		return sum
	}
	sum.Status = "открыт"
	if bal, err := s.xmrSvc.Balance(); err == nil {
		sum.Balance = xmr.FormatXMR(bal.Unlocked)
	}
	return sum
}

// --- XMR: детальная страница ---

// xmrViewLocked собирает данные детальной страницы XMR (баланс/приём/история).
func (s *Server) xmrViewLocked(sess *contour.Session) *xmrView {
	v := &xmrView{Available: true, Configured: true, Networks: []string{"stagenet", "mainnet"}}
	if xw, err := sess.Wallet().XMR(); err == nil {
		v.Network = xw.Network
	}
	if s.xmrSvc == nil {
		v.Err = "кошелёк не открыт на ноде (monero-wallet-rpc недоступен или неверный пароль)"
		return v
	}
	v.Opened = true
	if bal, err := s.xmrSvc.Balance(); err != nil {
		v.Err = "не удалось получить баланс: нода недоступна"
	} else {
		v.Balance = xmr.FormatXMR(bal.Unlocked)
		v.Total = xmr.FormatXMR(bal.Total)
	}
	if addr, err := s.xmrSvc.Address(); err == nil {
		v.ReceiveAddr = addr
		v.ReceiveQR = qrSVG(addr) // monero-адреса регистрозависимы — не uppercase'им
	}
	if hist, err := s.xmrSvc.History(); err == nil {
		for _, tr := range hist {
			v.History = append(v.History, xmrTxnRow{
				TxID: tr.TxID, Amount: xmr.FormatXMR(tr.AmountPico),
				Incoming: tr.Incoming, Confirmations: tr.Confirmations,
			})
		}
	}
	return v
}

// handleWalletXMR — детальная страница XMR-кошелька.
func (s *Server) handleWalletXMR(w http.ResponseWriter, r *http.Request) {
	s.withSession(w, r, func(sess *contour.Session, csrf string) {
		if s.moneroRPCAddr == "" {
			s.renderWallet(w, csrf, &walletView{Page: "xmr", XMR: &xmrView{Available: false}}, "", "")
			return
		}
		if !sess.Wallet().HasXMR() {
			redirect(w, r, "/wallet/xmr/setup")
			return
		}
		s.renderWallet(w, csrf, &walletView{Page: "xmr", XMR: s.xmrViewLocked(sess)}, "", "")
	})
}

// handleWalletXMRSetupForm — страница создания/импорта XMR-кошелька.
func (s *Server) handleWalletXMRSetupForm(w http.ResponseWriter, r *http.Request) {
	s.withSession(w, r, func(sess *contour.Session, csrf string) {
		if s.moneroRPCAddr == "" {
			s.renderWallet(w, csrf, &walletView{Page: "xmr", XMR: &xmrView{Available: false}}, "", "")
			return
		}
		if sess.Wallet().HasXMR() {
			redirect(w, r, "/wallet/xmr")
			return
		}
		s.renderWallet(w, csrf, &walletView{Page: "xmr", XMR: &xmrView{Available: true, Setup: true, Networks: []string{"stagenet", "mainnet"}}}, "", "")
	})
}

func (s *Server) xmrSetupError(w http.ResponseWriter, csrf, msg string) {
	s.renderWallet(w, csrf, &walletView{Page: "xmr", XMR: &xmrView{Available: true, Setup: true, Networks: []string{"stagenet", "mainnet"}}}, msg, "")
}

// handleWalletXMRSetup создаёт/открывает XMR-кошелёк. Валидирует open_wallet ДО сохранения.
func (s *Server) handleWalletXMRSetup(w http.ResponseWriter, r *http.Request) {
	s.withSession(w, r, func(sess *contour.Session, csrf string) {
		if s.moneroRPCAddr == "" || sess.Wallet().HasXMR() {
			redirect(w, r, "/wallet/xmr")
			return
		}
		network := r.PostFormValue("network")
		file := strings.TrimSpace(r.PostFormValue("wallet_file"))
		pass := r.PostFormValue("wallet_pass")
		if file == "" {
			s.xmrSetupError(w, csrf, "укажите имя wallet-файла")
			return
		}
		rpc := xmr.NewClient(s.moneroRPCAddr, s.moneroRPCUser, s.moneroRPCPass)
		created := r.PostFormValue("mode") == "create"
		if created {
			if err := rpc.CreateWallet(file, pass, "English"); err != nil {
				s.xmrSetupError(w, csrf, "не удалось создать wallet на ноде: "+friendlyErr(err))
				return
			}
		}
		if err := rpc.OpenWallet(file, pass); err != nil {
			s.xmrSetupError(w, csrf, "не удалось открыть wallet на ноде: "+friendlyErr(err))
			return
		}
		if err := sess.Wallet().InitXMR(network, file, pass); err != nil {
			s.xmrSetupError(w, csrf, friendlyErr(err))
			return
		}
		s.xmrSvc = wallet.NewXMRService(sess.Wallet(), rpc)
		v := s.xmrViewLocked(sess)
		// При СОЗДАНИИ показываем 25-словный сид один раз (сид генерирует нода — запрашиваем).
		if created {
			if seed, err := s.xmrSvc.Mnemonic(); err == nil {
				v.ShowMnemonic = seed
			}
		}
		s.renderWallet(w, csrf, &walletView{Page: "xmr", XMR: v}, "", "XMR-кошелёк настроен.")
	})
}

// handleWalletXMRNewAddress создаёт новый субадрес приёма (защита от reuse).
func (s *Server) handleWalletXMRNewAddress(w http.ResponseWriter, r *http.Request) {
	s.withSession(w, r, func(_ *contour.Session, _ string) {
		if s.xmrSvc != nil {
			if _, err := s.xmrSvc.NewSubaddress(); err != nil {
				log.Printf("wallet/xmr: create_address: %v", err)
			}
		}
		redirect(w, r, "/wallet/xmr")
	})
}

// --- XMR: отправка ---

func (s *Server) handleWalletXMRSendPreview(w http.ResponseWriter, r *http.Request) {
	s.withSession(w, r, func(sess *contour.Session, csrf string) {
		if s.xmrSvc == nil {
			redirect(w, r, "/wallet/xmr")
			return
		}
		to := strings.TrimSpace(r.PostFormValue("to"))
		amountPico, err := xmr.ParseXMR(r.PostFormValue("amount"))
		if err != nil {
			s.renderWallet(w, csrf, &walletView{Page: "xmr", XMR: s.xmrViewLocked(sess)}, err.Error(), "")
			return
		}
		valid, err := s.xmrSvc.ValidateAddress(to)
		if err != nil {
			s.renderWallet(w, csrf, &walletView{Page: "xmr", XMR: s.xmrViewLocked(sess)}, "не удалось проверить адрес: нода недоступна", "")
			return
		}
		if !valid {
			s.renderWallet(w, csrf, &walletView{Page: "xmr", XMR: s.xmrViewLocked(sess)}, "неверный адрес Monero (не для этой сети?)", "")
			return
		}
		v := s.xmrViewLocked(sess)
		v.Confirm = &xmrSendConfirm{To: to, AmountXMR: xmr.FormatXMR(amountPico), AmountPico: amountPico}
		s.renderWallet(w, csrf, &walletView{Page: "xmr", XMR: v}, "", "")
	})
}

func (s *Server) handleWalletXMRSendConfirm(w http.ResponseWriter, r *http.Request) {
	s.withSession(w, r, func(sess *contour.Session, csrf string) {
		if s.xmrSvc == nil {
			redirect(w, r, "/wallet/xmr")
			return
		}
		to := strings.TrimSpace(r.PostFormValue("to"))
		amountPico, err := strconv.ParseUint(r.PostFormValue("amount_pico"), 10, 64)
		if err != nil || amountPico == 0 {
			s.renderWallet(w, csrf, &walletView{Page: "xmr", XMR: s.xmrViewLocked(sess)}, "неверная сумма", "")
			return
		}
		res, err := s.xmrSvc.Send(to, amountPico)
		if err != nil {
			s.renderWallet(w, csrf, &walletView{Page: "xmr", XMR: s.xmrViewLocked(sess)}, friendlyErr(err), "")
			return
		}
		s.renderWallet(w, csrf, &walletView{Page: "xmr", XMR: s.xmrViewLocked(sess)}, "",
			"Отправлено. TxID: "+res.TxHash+" · комиссия "+xmr.FormatXMR(res.FeePico)+" XMR")
	})
}

// --- XMR: показ сид-фразы за re-auth ---

func (s *Server) handleWalletXMRSeedForm(w http.ResponseWriter, r *http.Request) {
	s.withSession(w, r, func(sess *contour.Session, csrf string) {
		if s.moneroRPCAddr == "" || !sess.Wallet().HasXMR() {
			redirect(w, r, "/wallet/xmr")
			return
		}
		s.renderWallet(w, csrf, &walletView{Page: "xmr", XMR: &xmrView{Available: true, Configured: true, SeedForm: true}}, "", "")
	})
}

// handleWalletXMRSeedReveal сверяет пароль входа и показывает 25-словный сид (query_key у ноды).
func (s *Server) handleWalletXMRSeedReveal(w http.ResponseWriter, r *http.Request) {
	s.withSession(w, r, func(sess *contour.Session, csrf string) {
		if s.moneroRPCAddr == "" || !sess.Wallet().HasXMR() {
			redirect(w, r, "/wallet/xmr")
			return
		}
		seedForm := &xmrView{Available: true, Configured: true, SeedForm: true}
		pw := []byte(r.PostFormValue("password"))
		ok := sess.VerifyLoginPassword(pw)
		crypto.Zero(pw)
		if !ok {
			s.renderWallet(w, csrf, &walletView{Page: "xmr", XMR: seedForm}, "неверный пароль", "")
			return
		}
		if s.xmrSvc == nil {
			s.renderWallet(w, csrf, &walletView{Page: "xmr", XMR: seedForm}, "кошелёк не открыт на ноде — сид недоступен", "")
			return
		}
		seed, err := s.xmrSvc.Mnemonic()
		if err != nil {
			s.renderWallet(w, csrf, &walletView{Page: "xmr", XMR: seedForm}, "не удалось получить сид: нода недоступна", "")
			return
		}
		s.renderWallet(w, csrf, &walletView{Page: "xmr", XMR: &xmrView{Available: true, Configured: true, ShowMnemonic: seed}}, "", "")
	})
}
