package web

import (
	"html/template"
	"log"
	"net/http"
	"strconv"
	"strings"

	"foxhole/internal/contour"
	"foxhole/internal/wallet"
	"foxhole/internal/wallet/xmr"
)

// xmrView — модель раздела Monero на странице /wallet.
type xmrView struct {
	Available  bool // задан monero-wallet-rpc (иначе секция сообщает о недоступности)
	NeedsSetup bool // кошелёк ещё не сконфигурирован в Store
	Opened     bool // кошелёк открыт на ноде (xmrSvc активен)
	Networks   []string
	Network    string

	Balance     string // разблокированный баланс, XMR (из piconero)
	Total       string // общий баланс, XMR
	ReceiveAddr string
	ReceiveQR   template.HTML
	History     []xmrTxnRow

	Confirm *xmrSendConfirm
	Err     string // ошибка RPC (нода недоступна и т.п.) — показать в секции, не роняя страницу

	// ShowMnemonic — 25-словный сид, показываемый ОДИН РАЗ сразу после создания кошелька (бэкап).
	ShowMnemonic string
}

type xmrTxnRow struct {
	TxID          string
	Amount        string // XMR
	Incoming      bool
	Confirmations uint64
}

type xmrSendConfirm struct {
	To         string
	AmountXMR  string
	AmountPico uint64
}

// startXMRLocked открывает XMR-кошелёк на monero-wallet-rpc, если он сконфигурирован. Держит s.mu.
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

// xmrViewLocked собирает модель XMR-раздела (держит s.mu через withSession).
func (s *Server) xmrViewLocked(sess *contour.Session) *xmrView {
	v := &xmrView{Networks: []string{"stagenet", "mainnet"}}
	if s.moneroRPCAddr == "" {
		return v // Available=false
	}
	v.Available = true
	if !sess.Wallet().HasXMR() {
		v.NeedsSetup = true
		return v
	}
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

// handleWalletXMRSetup создаёт/открывает XMR-кошелёк. Валидирует open_wallet на ноде ДО
// сохранения в Store (не персистим неоткрываемую конфигурацию).
func (s *Server) handleWalletXMRSetup(w http.ResponseWriter, r *http.Request) {
	s.withSession(w, r, func(sess *contour.Session, csrf string) {
		if s.moneroRPCAddr == "" || sess.Wallet().HasXMR() {
			redirect(w, r, "/wallet")
			return
		}
		network := r.PostFormValue("network")
		file := strings.TrimSpace(r.PostFormValue("wallet_file"))
		pass := r.PostFormValue("wallet_pass")
		if file == "" {
			s.walletSetupError(w, sess, csrf, "укажите имя wallet-файла")
			return
		}
		rpc := xmr.NewClient(s.moneroRPCAddr, s.moneroRPCUser, s.moneroRPCPass)
		created := r.PostFormValue("mode") == "create"
		if created {
			if err := rpc.CreateWallet(file, pass, "English"); err != nil {
				s.walletSetupError(w, sess, csrf, "не удалось создать wallet на ноде: "+friendlyErr(err))
				return
			}
		}
		if err := rpc.OpenWallet(file, pass); err != nil {
			s.walletSetupError(w, sess, csrf, "не удалось открыть wallet на ноде: "+friendlyErr(err))
			return
		}
		if err := sess.Wallet().InitXMR(network, file, pass); err != nil {
			s.walletSetupError(w, sess, csrf, friendlyErr(err))
			return
		}
		s.xmrSvc = wallet.NewXMRService(sess.Wallet(), rpc)
		// При СОЗДАНИИ нового кошелька показываем 25-словный сид Monero ОДИН РАЗ (для бэкапа):
		// в отличие от BTC, сид генерирует нода, поэтому его надо запросить и предъявить владельцу.
		wv := s.walletViewLocked(sess, "")
		if created {
			if seed, err := s.xmrSvc.Mnemonic(); err == nil {
				wv.XMR.ShowMnemonic = seed
			}
		}
		s.html(w, "wallet", viewData{Authed: true, CSRF: csrf, Wallet: wv, Flash: "XMR-кошелёк настроен."})
	})
}

// handleWalletXMRNewAddress создаёт новый субадрес приёма (защита от reuse).
func (s *Server) handleWalletXMRNewAddress(w http.ResponseWriter, r *http.Request) {
	s.withSession(w, r, func(sess *contour.Session, _ string) {
		if s.xmrSvc != nil {
			if _, err := s.xmrSvc.NewSubaddress(); err != nil {
				log.Printf("wallet/xmr: create_address: %v", err)
			}
		}
		redirect(w, r, "/wallet")
	})
}

// handleWalletXMRSendPreview валидирует адрес (силами ноды) и сумму, показывает подтверждение.
// Комиссию Monero считает нода при отправке (показывается по факту на шаге подтверждения).
func (s *Server) handleWalletXMRSendPreview(w http.ResponseWriter, r *http.Request) {
	s.withSession(w, r, func(sess *contour.Session, csrf string) {
		if s.xmrSvc == nil {
			redirect(w, r, "/wallet")
			return
		}
		to := strings.TrimSpace(r.PostFormValue("to"))
		amountPico, err := xmr.ParseXMR(r.PostFormValue("amount"))
		if err != nil {
			s.walletSetupError(w, sess, csrf, err.Error())
			return
		}
		valid, err := s.xmrSvc.ValidateAddress(to)
		if err != nil {
			s.walletSetupError(w, sess, csrf, "не удалось проверить адрес: нода недоступна")
			return
		}
		if !valid {
			s.walletSetupError(w, sess, csrf, "неверный адрес Monero (не для этой сети?)")
			return
		}
		wv := s.walletViewLocked(sess, "")
		wv.XMR.Confirm = &xmrSendConfirm{To: to, AmountXMR: xmr.FormatXMR(amountPico), AmountPico: amountPico}
		s.html(w, "wallet", viewData{Authed: true, CSRF: csrf, Wallet: wv})
	})
}

// handleWalletXMRSendConfirm выполняет перевод через monero-wallet-rpc.
func (s *Server) handleWalletXMRSendConfirm(w http.ResponseWriter, r *http.Request) {
	s.withSession(w, r, func(sess *contour.Session, csrf string) {
		if s.xmrSvc == nil {
			redirect(w, r, "/wallet")
			return
		}
		to := strings.TrimSpace(r.PostFormValue("to"))
		amountPico, err := strconv.ParseUint(r.PostFormValue("amount_pico"), 10, 64)
		if err != nil || amountPico == 0 {
			s.walletSetupError(w, sess, csrf, "неверная сумма")
			return
		}
		res, err := s.xmrSvc.Send(to, amountPico)
		if err != nil {
			s.walletSetupError(w, sess, csrf, friendlyErr(err))
			return
		}
		s.html(w, "wallet", viewData{Authed: true, CSRF: csrf, Wallet: s.walletViewLocked(sess, ""),
			Flash: "Отправлено. TxID: " + res.TxHash + " · комиссия " + xmr.FormatXMR(res.FeePico) + " XMR"})
	})
}
