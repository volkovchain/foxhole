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
	"foxhole/internal/wallet"
	"foxhole/internal/wallet/btc"

	"rsc.io/qr"
)

// walletView — модель раздела «Кошелёк» (пока только BTC; XMR — Этап 3).
type walletView struct {
	NeedsSetup bool     // кошелёк ещё не сконфигурирован — показать форму создания/импорта
	Networks   []string // варианты сети для формы

	HasBTC      bool
	Network     string
	ReceiveAddr string        // текущий адрес приёма (bech32, lowercase)
	ReceiveQR   template.HTML // inline-SVG QR адреса (CSP-safe, без внешних ресурсов)
	Balance     string        // подтверждённый баланс в BTC (из int64 сатоши)

	Backend      string // "offline" | "neutrino"
	Synced       bool
	Height       int32
	Experimental bool // бэкенд neutrino: баланс/история НЕ верифицированы (см. neutrino.go)

	History []txnRow

	// ShowMnemonic — сид, показываемый ОДИН РАЗ сразу после генерации (для бэкапа). Пусто иначе.
	ShowMnemonic string

	// Confirm — данные экрана подтверждения отправки (!= nil ⇒ показать подтверждение вместо форм).
	Confirm *sendConfirm

	// XMR — раздел Monero (nil ⇒ не показывать; заполняется, если задан monero-wallet-rpc).
	XMR *xmrView
}

// sendConfirm — предпросмотр отправки для явного подтверждения получателя/суммы/комиссии.
type sendConfirm struct {
	To        string
	AmountBTC string
	FeeBTC    string
	TotalBTC  string
	AmountSat int64 // переносится в скрытом поле формы подтверждения (без повторного парсинга дробей)
	FeeRateVB int64
}

// txnRow — строка истории для шаблона (суммы отформатированы из сатоши, без float).
type txnRow struct {
	TxID          string
	Amount        string // знаковый BTC
	Incoming      bool
	Confirmations int32
}

const satPerBTC int64 = 100_000_000

// formatBTC форматирует сумму в сатоши как строку BTC с 8 знаками, целочисленно (без float —
// инвариант средств). Знак сохраняется.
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

// qrSVG рендерит адрес как inline-SVG QR. Разметку строим сами из проверенного bech32-адреса —
// внешних запросов нет (CSP не нарушается). Пустая строка при ошибке кодирования.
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

// startWalletLocked (под)нимает BTC-сервис текущей сессии, если кошелёк сконфигурирован.
// Держит s.mu (вызывается из establishLocked и после setup). Ошибку бэкенда логируем без секретов
// и деградируем на offline, чтобы адреса приёма продолжали работать.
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

// handleWallet — страница раздела «Кошелёк»: форма создания (если не настроен) либо баланс/приём/история.
func (s *Server) handleWallet(w http.ResponseWriter, r *http.Request) {
	s.withSession(w, r, func(sess *contour.Session, csrf string) {
		s.html(w, "wallet", viewData{Authed: true, CSRF: csrf, Wallet: s.walletViewLocked(sess, "")})
	})
}

// walletViewLocked собирает модель раздела. Держит s.mu (через withSession). showMnemonic!=""
// показывается один раз после генерации.
func (s *Server) walletViewLocked(sess *contour.Session, showMnemonic string) *walletView {
	wv := &walletView{Networks: []string{"testnet", "mainnet"}, ShowMnemonic: showMnemonic}
	wv.XMR = s.xmrViewLocked(sess)
	if !sess.Wallet().HasBTC() {
		wv.NeedsSetup = true
		return wv
	}
	net, _ := sess.Wallet().BTCNetwork()
	wv.HasBTC = true
	wv.Network = string(net)
	if addr, err := sess.Wallet().CurrentReceiveAddress(); err == nil {
		wv.ReceiveAddr = addr
		wv.ReceiveQR = qrSVG(strings.ToUpper(addr)) // uppercase → компактный alphanumeric-QR
	}
	wv.Backend = "offline"
	if s.btcSvc != nil {
		st := s.btcSvc.Status()
		wv.Backend = st.Backend
		wv.Synced = st.Synced
		wv.Height = st.Height
		wv.Experimental = st.Backend == "neutrino"
		if bal, err := s.btcSvc.Balance(); err == nil {
			wv.Balance = formatBTC(bal.Confirmed)
		}
		if hist, err := s.btcSvc.History(); err == nil {
			for _, t := range hist {
				wv.History = append(wv.History, txnRow{
					TxID: t.TxID, Amount: formatBTC(t.AmountSat),
					Incoming: t.AmountSat >= 0, Confirmations: t.Confirmations,
				})
			}
		}
	}
	return wv
}

// handleWalletSetup создаёт BTC-кошелёк: импорт своей BIP39-фразы или генерация новой. При
// генерации фраза показывается ОДИН РАЗ для бэкапа (это master-секрет — под DEK, под duress-erase).
func (s *Server) handleWalletSetup(w http.ResponseWriter, r *http.Request) {
	s.withSession(w, r, func(sess *contour.Session, csrf string) {
		if sess.Wallet().HasBTC() {
			redirect(w, r, "/wallet")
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
				s.walletSetupError(w, sess, csrf, "не удалось сгенерировать сид: "+err.Error())
				return
			}
			mnemonic, generated = m, m
		}
		if err := sess.Wallet().InitBTC(mnemonic, net); err != nil {
			s.walletSetupError(w, sess, csrf, friendlyErr(err))
			return
		}
		s.startWalletLocked()
		// Показываем сгенерированный сид один раз (для бэкапа). При импорте своей фразы не показываем.
		s.html(w, "wallet", viewData{Authed: true, CSRF: csrf, Wallet: s.walletViewLocked(sess, generated)})
	})
}

func (s *Server) walletSetupError(w http.ResponseWriter, sess *contour.Session, csrf, msg string) {
	wv := s.walletViewLocked(sess, "")
	s.html(w, "wallet", viewData{Authed: true, CSRF: csrf, Wallet: wv, Error: msg})
}

// parseBTCAmount переводит строку суммы в BTC («0.001») в сатоши БЕЗ float (строковый разбор
// целой и дробной частей ≤8 знаков) — деньги только целочисленно.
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
	sat := w*satPerBTC + f
	if sat <= 0 {
		return 0, errors.New("сумма должна быть положительной")
	}
	return sat, nil
}

// feeRatePerKB читает комиссию из формы (сатоши/вбайт, по умолчанию 2) и переводит в сатоши/кБ.
func feeRatePerKB(form string) int64 {
	vb := int64(atoiOr(form, 2))
	if vb < 1 {
		vb = 1
	}
	return vb * 1000
}

// handleWalletSendPreview строит и подписывает транзакцию (без броадкаста) и показывает экран
// подтверждения с явными получателем/суммой/комиссией.
func (s *Server) handleWalletSendPreview(w http.ResponseWriter, r *http.Request) {
	s.withSession(w, r, func(sess *contour.Session, csrf string) {
		if !sess.Wallet().HasBTC() || s.btcSvc == nil {
			redirect(w, r, "/wallet")
			return
		}
		to := strings.TrimSpace(r.PostFormValue("to"))
		amountSat, err := parseBTCAmount(r.PostFormValue("amount"))
		if err != nil {
			s.walletSetupError(w, sess, csrf, err.Error())
			return
		}
		feeVB := int64(atoiOr(r.PostFormValue("fee_rate"), 2))
		built, err := s.btcSvc.PrepareSend(to, amountSat, feeRatePerKB(r.PostFormValue("fee_rate")))
		if err != nil {
			s.walletSetupError(w, sess, csrf, friendlyErr(err))
			return
		}
		wv := s.walletViewLocked(sess, "")
		wv.Confirm = &sendConfirm{
			To: to, AmountBTC: formatBTC(amountSat), FeeBTC: formatBTC(built.FeeSat),
			TotalBTC: formatBTC(amountSat + built.FeeSat), AmountSat: amountSat, FeeRateVB: feeVB,
		}
		s.html(w, "wallet", viewData{Authed: true, CSRF: csrf, Wallet: wv})
	})
}

// handleWalletSendConfirm перестраивает, подписывает и БРОАДКАСТИТ транзакцию через Tor.
func (s *Server) handleWalletSendConfirm(w http.ResponseWriter, r *http.Request) {
	s.withSession(w, r, func(sess *contour.Session, csrf string) {
		if !sess.Wallet().HasBTC() || s.btcSvc == nil {
			redirect(w, r, "/wallet")
			return
		}
		to := strings.TrimSpace(r.PostFormValue("to"))
		amountSat, err := strconv.ParseInt(r.PostFormValue("amount_sat"), 10, 64)
		if err != nil || amountSat <= 0 {
			s.walletSetupError(w, sess, csrf, "неверная сумма")
			return
		}
		built, err := s.btcSvc.Send(to, amountSat, feeRatePerKB(r.PostFormValue("fee_rate")))
		if err != nil {
			s.walletSetupError(w, sess, csrf, friendlyErr(err))
			return
		}
		wv := s.walletViewLocked(sess, "")
		s.html(w, "wallet", viewData{Authed: true, CSRF: csrf, Wallet: wv,
			Flash: "Отправлено. TxID: " + built.TxID})
	})
}

// handleWalletNewAddress выдаёт свежий адрес приёма (продвигает HD-индекс, защита от reuse).
func (s *Server) handleWalletNewAddress(w http.ResponseWriter, r *http.Request) {
	s.withSession(w, r, func(sess *contour.Session, _ string) {
		if !sess.Wallet().HasBTC() {
			redirect(w, r, "/wallet")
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
		redirect(w, r, "/wallet")
	})
}
