package web

import (
	"errors"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"strconv"
	"strings"

	"foxhole/internal/contour"
	"foxhole/internal/crypto"
	"foxhole/internal/organize"
	"foxhole/internal/wallet"
	"foxhole/internal/wallet/btc"

	"rsc.io/qr"
)

// walletView — общая модель раздела «Кошелёк». Page выбирает, что рендерит шаблон:
// "overview" — список кошельков; "btc"/"xmr" — детальная страница/поток создания одного кошелька.
type walletView struct {
	ShowBTC    bool
	ShowXMR    bool
	Page       string // overview | btc | xmr
	BTCSummary walletSummary
	XMRSummary walletSummary
	BTC        *btcView
	XMR        *xmrView
}

// walletSummary — строка обзора одного кошелька.
type walletSummary struct {
	GroupID    string
	Tags       []string
	Configured bool
	Available  bool // применимо к XMR: задан ли monero-wallet-rpc
	Network    string
	Balance    string // отформатированный баланс ("" если неизвестен)
	Status     string // человекочитаемый статус
	Link       string // куда ведёт карточка (детали или setup)
}

// btcView — модель страницы BTC-кошелька (детали / setup / показ сида / подтверждение отправки).
type btcView struct {
	Configured   bool
	Network      string
	Networks     []string
	ReceiveAddr  string
	ReceiveQR    template.HTML
	Balance      string
	Backend      string
	Synced       bool
	Height       int32
	Experimental bool
	History      []txnRow

	Confirm      *sendConfirm // != nil ⇒ экран подтверждения отправки
	Setup        bool         // ⇒ форма создания/импорта
	SeedForm     bool         // ⇒ форма повторного ввода пароля для показа сида
	ShowMnemonic string       // сид: один раз после создания ЛИБО после успешного re-auth
}

// sendConfirm — предпросмотр отправки для явного подтверждения получателя/суммы/комиссии.
type sendConfirm struct {
	To        string
	AmountBTC string
	FeeBTC    string
	TotalBTC  string
	AmountSat int64
	FeeRateVB int64
}

// txnRow — строка истории (суммы отформатированы из сатоши, без float).
type txnRow struct {
	TxID          string
	Amount        string
	Incoming      bool
	Confirmations int32
}

const satPerBTC int64 = 100_000_000
const maxBTCSupplySat int64 = 21_000_000 * satPerBTC

// formatBTC форматирует сумму в сатоши как строку BTC с 8 знаками, целочисленно (без float).
func formatBTC(sat int64) string {
	neg := sat < 0
	if neg {
		sat = -sat
	}
	s := fmt.Sprintf("%d.%08d", sat/satPerBTC, sat%satPerBTC)
	if neg {
		return "-" + s
	}
	return s
}

// qrSVG рендерит данные как inline-SVG QR (CSP-safe: разметка строится локально, без внешних
// запросов). Пустая строка при ошибке кодирования.
func qrSVG(data string) template.HTML {
	code, err := qr.Encode(data, qr.M)
	if err != nil {
		return ""
	}
	n := code.Size
	const scale, quiet = 4, 4
	dim := (n + 2*quiet) * scale
	var b strings.Builder
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" viewBox="0 0 %d %d" shape-rendering="crispEdges" role="img" aria-label="QR адреса приёма">`, dim, dim, dim, dim)
	b.WriteString(`<rect width="100%" height="100%" fill="#fff"/>`)
	for y := 0; y < n; y++ {
		for x := 0; x < n; x++ {
			if code.Black(x, y) {
				fmt.Fprintf(&b, `<rect x="%d" y="%d" width="%d" height="%d"/>`, (x+quiet)*scale, (y+quiet)*scale, scale, scale)
			}
		}
	}
	b.WriteString(`</svg>`)
	return template.HTML(b.String()) //nolint:gosec — разметка построена локально из проверенного адреса
}

// renderWallet рендерит страницу раздела с заданной моделью/ошибкой/флешем.
func (s *Server) renderWallet(w http.ResponseWriter, csrf string, wv *walletView, errMsg, flash string) {
	s.html(w, "wallet", viewData{Authed: true, CSRF: csrf, Wallet: wv, Error: errMsg, Flash: flash})
}

// startWalletLocked (под)нимает BTC-сервис текущей сессии, если кошелёк сконфигурирован.
func (s *Server) startWalletLocked() {
	s.btcSvc = nil
	if s.sess == nil || !s.sess.Wallet().HasBTC() {
		return
	}
	net, ok := s.sess.Wallet().BTCNetwork()
	if !ok {
		return
	}
	var chain btc.Chain
	if s.walletChainFactory != nil {
		c, err := s.walletChainFactory(net)
		if err != nil {
			log.Printf("wallet: chain-бэкенд (%s): %v; откат на offline", net, err)
			chain = btc.NewOffline()
		} else {
			chain = c
		}
	} else {
		chain = btc.NewOffline()
	}
	svc := wallet.NewBTCService(s.sess.Wallet(), chain)
	if err := svc.Start(); err != nil {
		log.Printf("wallet: запуск chain-бэкенда: %v", err)
		return
	}
	s.btcSvc = svc
}

// --- обзор ---

// handleWalletOverview — список кошельков (BTC, XMR) со сводкой; ссылки на детали/создание.
func (s *Server) handleWalletOverview(w http.ResponseWriter, r *http.Request) {
	s.withSession(w, r, func(sess *contour.Session, csrf string) {
		group, tags := filterValues(r)
		groups := sess.Vault().Groups()
		bl, xl := sess.Wallet().Labels("btc"), sess.Wallet().Labels("xmr")
		wv := &walletView{Page: "overview", BTCSummary: s.btcSummaryLocked(sess), XMRSummary: s.xmrSummaryLocked(sess)}
		wv.XMRSummary.Configured = sess.Wallet().HasXMR()
		wv.BTCSummary.GroupID, wv.BTCSummary.Tags = organize.EffectiveGroup(groups, bl.GroupID), bl.Tags
		wv.XMRSummary.GroupID, wv.XMRSummary.Tags = organize.EffectiveGroup(groups, xl.GroupID), xl.Tags
		wv.ShowBTC = (wv.BTCSummary.Configured || (group == "" && len(tags) == 0)) && organize.Match(groups, bl, group, tags)
		wv.ShowXMR = (sess.Wallet().HasXMR() || (group == "" && len(tags) == 0)) && organize.Match(groups, xl, group, tags)
		s.organizationHTML(w, sess, "wallet", viewData{Authed: true, CSRF: csrf, Wallet: wv, FilterGroup: group, FilterTags: tags, FilterAction: "/wallet/search", FilterReset: "/wallet"})
	})
}

func (s *Server) btcSummaryLocked(sess *contour.Session) walletSummary {
	sum := walletSummary{Available: true, Link: "/wallet/btc/setup", Status: "не настроен"}
	if !sess.Wallet().HasBTC() {
		return sum
	}
	sum.Configured = true
	sum.Link = "/wallet/btc"
	net, _ := sess.Wallet().BTCNetwork()
	sum.Network = string(net)
	sum.Status = "offline"
	if s.btcSvc != nil {
		st := s.btcSvc.Status()
		sum.Status = st.Backend
		if st.Synced {
			sum.Status = fmt.Sprintf("%s · синхронизирован", st.Backend)
			if bal, err := s.btcSvc.Balance(); err == nil {
				sum.Balance = formatBTC(bal.Confirmed)
			}
		} else if st.Backend == "offline" {
			sum.Status = "offline (баланс недоступен)"
		} else {
			sum.Status = st.Backend + " · синхронизация…"
		}
	}
	return sum
}

// --- BTC: детальная страница ---

// btcViewLocked собирает данные детальной страницы BTC (баланс/приём/история).
func (s *Server) btcViewLocked(sess *contour.Session) *btcView {
	v := &btcView{Configured: true, Networks: []string{"testnet", "mainnet"}}
	net, _ := sess.Wallet().BTCNetwork()
	v.Network = string(net)
	if addr, err := sess.Wallet().CurrentReceiveAddress(); err == nil {
		v.ReceiveAddr = addr
		v.ReceiveQR = qrSVG(strings.ToUpper(addr)) // uppercase → компактный alphanumeric-QR
	}
	v.Backend = "offline"
	if s.btcSvc != nil {
		st := s.btcSvc.Status()
		v.Backend, v.Synced, v.Height = st.Backend, st.Synced, st.Height
		v.Experimental = st.Backend == "neutrino"
		if bal, err := s.btcSvc.Balance(); err == nil {
			v.Balance = formatBTC(bal.Confirmed)
		}
		if hist, err := s.btcSvc.History(); err == nil {
			for _, t := range hist {
				v.History = append(v.History, txnRow{
					TxID: t.TxID, Amount: formatBTC(t.AmountSat),
					Incoming: t.AmountSat >= 0, Confirmations: t.Confirmations,
				})
			}
		}
	}
	return v
}

// handleWalletBTC — детальная страница BTC-кошелька. Не настроен → на setup.
func (s *Server) handleWalletBTC(w http.ResponseWriter, r *http.Request) {
	s.withSession(w, r, func(sess *contour.Session, csrf string) {
		if !sess.Wallet().HasBTC() {
			redirect(w, r, "/wallet/btc/setup")
			return
		}
		s.renderWallet(w, csrf, &walletView{Page: "btc", BTC: s.btcViewLocked(sess)}, "", "")
	})
}

// handleWalletBTCSetupForm — страница создания/импорта BTC-кошелька.
func (s *Server) handleWalletBTCSetupForm(w http.ResponseWriter, r *http.Request) {
	s.withSession(w, r, func(sess *contour.Session, csrf string) {
		if sess.Wallet().HasBTC() {
			redirect(w, r, "/wallet/btc")
			return
		}
		s.renderWallet(w, csrf, &walletView{Page: "btc", BTC: &btcView{Setup: true, Networks: []string{"testnet", "mainnet"}}}, "", "")
	})
}

func (s *Server) btcSetupError(w http.ResponseWriter, csrf, msg string) {
	s.renderWallet(w, csrf, &walletView{Page: "btc", BTC: &btcView{Setup: true, Networks: []string{"testnet", "mainnet"}}}, msg, "")
}

// handleWalletBTCSetup создаёт (генерация) или импортирует BTC-кошелёк. При генерации сид
// показывается один раз для бэкапа.
func (s *Server) handleWalletBTCSetup(w http.ResponseWriter, r *http.Request) {
	s.withSession(w, r, func(sess *contour.Session, csrf string) {
		if sess.Wallet().HasBTC() {
			redirect(w, r, "/wallet/btc")
			return
		}
		net := btc.Testnet
		if r.PostFormValue("network") == "mainnet" {
			net = btc.Mainnet
		}
		mnemonic := strings.TrimSpace(r.PostFormValue("mnemonic"))
		generated := ""
		if mnemonic == "" {
			m, err := btc.NewMnemonic(128)
			if err != nil {
				s.btcSetupError(w, csrf, "не удалось сгенерировать сид: "+err.Error())
				return
			}
			mnemonic, generated = m, m
		}
		if err := sess.Wallet().InitBTC(mnemonic, net); err != nil {
			s.btcSetupError(w, csrf, friendlyErr(err))
			return
		}
		s.startWalletLocked()
		bv := s.btcViewLocked(sess)
		bv.ShowMnemonic = generated // при импорте своей фразы — пусто (не показываем)
		s.renderWallet(w, csrf, &walletView{Page: "btc", BTC: bv}, "", "BTC-кошелёк настроен.")
	})
}

// handleWalletBTCNewAddress выдаёт свежий адрес приёма (продвигает HD-индекс, защита от reuse).
func (s *Server) handleWalletBTCNewAddress(w http.ResponseWriter, r *http.Request) {
	s.withSession(w, r, func(sess *contour.Session, _ string) {
		if !sess.Wallet().HasBTC() {
			redirect(w, r, "/wallet/btc")
			return
		}
		var err error
		if s.btcSvc != nil {
			_, err = s.btcSvc.NewReceiveAddress()
		} else {
			_, err = sess.Wallet().NewReceiveAddress()
		}
		if err != nil {
			log.Printf("wallet: новый адрес приёма: %v", err)
		}
		redirect(w, r, "/wallet/btc")
	})
}

// --- BTC: отправка ---

func (s *Server) handleWalletBTCSendPreview(w http.ResponseWriter, r *http.Request) {
	s.withSession(w, r, func(sess *contour.Session, csrf string) {
		if !sess.Wallet().HasBTC() || s.btcSvc == nil {
			redirect(w, r, "/wallet/btc")
			return
		}
		to := strings.TrimSpace(r.PostFormValue("to"))
		amountSat, err := parseBTCAmount(r.PostFormValue("amount"))
		if err != nil {
			s.renderWallet(w, csrf, &walletView{Page: "btc", BTC: s.btcViewLocked(sess)}, err.Error(), "")
			return
		}
		feeVB := int64(atoiOr(r.PostFormValue("fee_rate"), 2))
		built, err := s.btcSvc.PrepareSend(to, amountSat, feeRatePerKB(r.PostFormValue("fee_rate")))
		if err != nil {
			s.renderWallet(w, csrf, &walletView{Page: "btc", BTC: s.btcViewLocked(sess)}, friendlyErr(err), "")
			return
		}
		bv := s.btcViewLocked(sess)
		bv.Confirm = &sendConfirm{
			To: to, AmountBTC: formatBTC(amountSat), FeeBTC: formatBTC(built.FeeSat),
			TotalBTC: formatBTC(amountSat + built.FeeSat), AmountSat: amountSat, FeeRateVB: feeVB,
		}
		s.renderWallet(w, csrf, &walletView{Page: "btc", BTC: bv}, "", "")
	})
}

func (s *Server) handleWalletBTCSendConfirm(w http.ResponseWriter, r *http.Request) {
	s.withSession(w, r, func(sess *contour.Session, csrf string) {
		if !sess.Wallet().HasBTC() || s.btcSvc == nil {
			redirect(w, r, "/wallet/btc")
			return
		}
		to := strings.TrimSpace(r.PostFormValue("to"))
		amountSat, err := strconv.ParseInt(r.PostFormValue("amount_sat"), 10, 64)
		if err != nil || amountSat <= 0 {
			s.renderWallet(w, csrf, &walletView{Page: "btc", BTC: s.btcViewLocked(sess)}, "неверная сумма", "")
			return
		}
		built, err := s.btcSvc.Send(to, amountSat, feeRatePerKB(r.PostFormValue("fee_rate")))
		if err != nil {
			s.renderWallet(w, csrf, &walletView{Page: "btc", BTC: s.btcViewLocked(sess)}, friendlyErr(err), "")
			return
		}
		s.renderWallet(w, csrf, &walletView{Page: "btc", BTC: s.btcViewLocked(sess)}, "", "Отправлено. TxID: "+built.TxID)
	})
}

// --- BTC: показ сид-фразы за re-auth ---

// handleWalletBTCSeedForm — форма повторного ввода пароля входа перед показом сида.
func (s *Server) handleWalletBTCSeedForm(w http.ResponseWriter, r *http.Request) {
	s.withSession(w, r, func(sess *contour.Session, csrf string) {
		if !sess.Wallet().HasBTC() {
			redirect(w, r, "/wallet/btc")
			return
		}
		s.renderWallet(w, csrf, &walletView{Page: "btc", BTC: &btcView{Configured: true, SeedForm: true}}, "", "")
	})
}

// handleWalletBTCSeedReveal сверяет пароль входа и показывает сид (master-ключ) при успехе.
func (s *Server) handleWalletBTCSeedReveal(w http.ResponseWriter, r *http.Request) {
	s.withSession(w, r, func(sess *contour.Session, csrf string) {
		if !sess.Wallet().HasBTC() {
			redirect(w, r, "/wallet/btc")
			return
		}
		pw := []byte(r.PostFormValue("password"))
		ok := sess.VerifyLoginPassword(pw)
		crypto.Zero(pw)
		if !ok {
			s.renderWallet(w, csrf, &walletView{Page: "btc", BTC: &btcView{Configured: true, SeedForm: true}}, "неверный пароль", "")
			return
		}
		bw, err := sess.Wallet().BTC()
		if err != nil {
			redirect(w, r, "/wallet/btc")
			return
		}
		s.renderWallet(w, csrf, &walletView{Page: "btc", BTC: &btcView{Configured: true, ShowMnemonic: bw.Mnemonic}}, "", "")
	})
}

// --- helpers ---

// parseBTCAmount переводит строку суммы в BTC («0.001») в сатоши БЕЗ float.
func parseBTCAmount(s string) (int64, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, errors.New("укажите сумму")
	}
	whole, frac, _ := strings.Cut(s, ".")
	if whole == "" {
		whole = "0"
	}
	w, err := strconv.ParseInt(whole, 10, 64)
	if err != nil || w < 0 {
		return 0, errors.New("неверная сумма")
	}
	if len(frac) > 8 {
		return 0, errors.New("слишком много знаков после точки (максимум 8)")
	}
	var f int64
	if frac != "" {
		frac += strings.Repeat("0", 8-len(frac))
		if f, err = strconv.ParseInt(frac, 10, 64); err != nil {
			return 0, errors.New("неверная дробная часть суммы")
		}
	}
	if w > (maxBTCSupplySat-f)/satPerBTC {
		return 0, errors.New("сумма превышает максимально возможный объём BTC")
	}
	sat := w*satPerBTC + f
	if sat <= 0 {
		return 0, errors.New("сумма должна быть положительной")
	}
	return sat, nil
}

// feeRatePerKB читает комиссию из формы (сатоши/вбайт, по умолчанию 2) и переводит в сатоши/кБ.
func feeRatePerKB(form string) int64 {
	vb, err := strconv.ParseInt(strings.TrimSpace(form), 10, 64)
	if err != nil {
		vb = 2
	}
	if vb < 1 {
		vb = 1
	}
	if vb > 10_000 {
		vb = 10_000
	}
	return vb * 1000
}
