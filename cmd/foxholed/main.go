// Command foxholed — демон Foxhole: web-UI контура, рассчитанный на публикацию как Tor
// hidden service. Слушает ТОЛЬКО loopback; наружу выводится через Tor (torrc HiddenService).
// Никогда не биндить на внешний интерфейс — модель угроз этого не предполагает (см. docs/02).
//
// Флаги:
//
//	-addr   адрес loopback для прослушивания (по умолчанию 127.0.0.1:8765)
//	-dir    каталог данных контура (по умолчанию $FOXHOLE_DIR или ~/.local/share/foxhole)
//	-idle   таймаут простоя сессии (по умолчанию 15m)
package main

import (
	"context"
	"flag"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/awnumar/memguard"

	"foxhole/internal/chat"
	"foxhole/internal/chat/xmpp"
	"foxhole/internal/contour"
	"foxhole/internal/wallet/btc"
	"foxhole/internal/wallet/xmr"
	"foxhole/internal/web"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8765", "loopback-адрес для прослушивания")
	dir := flag.String("dir", defaultDir(), "каталог данных контура")
	idle := flag.Duration("idle", 15*time.Minute, "таймаут простоя сессии")
	transport := flag.String("transport", "loopback", "транспорт чата: loopback (демо) | xmpp (через Tor)")
	torSocks := flag.String("tor-socks", "127.0.0.1:9050", "адрес Tor SOCKS5 для -transport=xmpp")
	xmppCACert := flag.String("xmpp-cacert", "", "путь к PEM CA-сертификату для доверия XMPP-серверу (pinning самоподписанного/onion-сертификата; для -transport=xmpp)")
	rotationLead := flag.Duration("rotation-lead", 7*24*time.Hour, "за сколько предупреждать о скоро-просроченной ротации")
	rotationNotify := flag.Bool("rotation-notify-xmpp", false, "дублировать напоминания о ротации по XMPP на свой JID (плейнтекст, в обход OTR; по умолчанию только локально в чат)")
	walletBackend := flag.String("wallet-btc-backend", "offline", "BTC chain-бэкенд: offline (адреса приёма, без сети) | neutrino (EXPERIMENTAL: BIP158 поверх Tor)")
	walletPeers := flag.String("wallet-btc-peers", "", "пиры neutrino через запятую (host:port, желательно .onion) — обязательны для neutrino")
	walletBirth := flag.Int("wallet-btc-birth", 0, "высота начала сканирования neutrino (0 = с генезиса)")
	moneroRPC := flag.String("monero-rpc", "", "адрес monero-wallet-rpc (loopback host:port); пусто = XMR-кошелёк выключен")
	moneroRPCUser := flag.String("monero-rpc-user", "", "логин HTTP-digest для monero-wallet-rpc (--rpc-login)")
	moneroRPCPass := flag.String("monero-rpc-pass", "", "пароль HTTP-digest для monero-wallet-rpc (--rpc-login)")
	moneroRPCPassFile := flag.String("monero-rpc-pass-file", "", "файл с паролем HTTP-digest (предпочтительно; секрет не попадает в argv)")
	flag.Parse()

	if !isLoopback(*addr) {
		log.Fatalf("отказ: -addr %q не является loopback. Демон обязан слушать только локально и публиковаться через Tor.", *addr)
	}
	if *moneroRPC != "" {
		if err := xmr.ValidateLoopbackAddress(*moneroRPC); err != nil {
			log.Fatalf("отказ: небезопасный -monero-rpc %q: %v", *moneroRPC, err)
		}
	}
	if *moneroRPCPass != "" && *moneroRPCPassFile != "" {
		log.Fatal("отказ: задайте только один из -monero-rpc-pass и -monero-rpc-pass-file")
	}
	if *moneroRPCPassFile != "" {
		value, err := os.ReadFile(*moneroRPCPassFile)
		if err != nil {
			log.Fatalf("не удалось прочитать -monero-rpc-pass-file: %v", err)
		}
		if len(value) == 0 || len(value) > 4096 {
			log.Fatal("отказ: файл пароля monero RPC пуст или слишком велик")
		}
		*moneroRPCPass = strings.TrimRight(string(value), "\r\n")
		for i := range value {
			value[i] = 0
		}
	}

	var chatFactory chat.TransportFactory
	enableOTR := false
	switch *transport {
	case "loopback", "":
		chatFactory = chat.NewLoopbackTransport
	case "xmpp":
		cfg := xmpp.Config{TorSOCKS: *torSocks}
		if *xmppCACert != "" {
			tlsCfg, err := xmpp.TLSConfigFromCAFile(*xmppCACert)
			if err != nil {
				log.Fatalf("не удалось загрузить -xmpp-cacert: %v", err)
			}
			cfg.TLSConfig = tlsCfg
		}
		chatFactory = xmpp.Factory(cfg)
		enableOTR = true // E2E OTRv3 поверх реального XMPP (для loopback-эха бессмысленно)
	default:
		log.Fatalf("неизвестный -transport %q (ожидается loopback|xmpp)", *transport)
	}

	// BTC chain-бэкенд кошелька. offline (дефолт) — только деривация адресов приёма, без сети.
	// neutrino — EXPERIMENTAL, только через Tor и с явными пирами (см. internal/wallet/btc/neutrino.go).
	var walletFactory web.WalletChainFactory
	switch *walletBackend {
	case "offline", "":
		walletFactory = nil // offline по умолчанию
	case "neutrino":
		peers := splitCSV(*walletPeers)
		if len(peers) == 0 {
			log.Fatalf("-wallet-btc-backend neutrino требует -wallet-btc-peers (DNS-сидинг отключён ради приватности)")
		}
		socks, birth, wdir := *torSocks, int32(*walletBirth), *dir
		walletFactory = func(net btc.Network) (btc.Chain, error) {
			return btc.NewNeutrino(btc.NeutrinoConfig{
				DataDir:      filepath.Join(wdir, "wallet-btc-"+string(net)),
				Network:      net,
				TorSOCKS:     socks,
				ConnectPeers: peers,
				BirthHeight:  birth,
			})
		}
	default:
		log.Fatalf("неизвестный -wallet-btc-backend %q (ожидается offline|neutrino)", *walletBackend)
	}

	memguard.CatchInterrupt()
	defer memguard.Purge()

	c := contour.New(*dir)
	srv := web.NewServer(web.Config{
		Contour: c, IdleTimeout: *idle, ChatTransport: chatFactory, EnableOTR: enableOTR,
		RotationLead: *rotationLead, RotationNotifyXMPP: *rotationNotify,
		WalletChainFactory: walletFactory,
		MoneroRPCAddr:      *moneroRPC,
		MoneroRPCUser:      *moneroRPCUser,
		MoneroRPCPass:      *moneroRPCPass,
	})

	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	// Фоновый idle-lock: периодически закрываем сессию при простое, даже без запросов.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				srv.MaybeLock()
				// Напоминания о ротации: при активной разблокированной сессии с подключённой
				// учёткой шлём себе сводку по просроченным/скоро-просроченным записям сейфа.
				// Антиспам — внутри (RotationRepeat), так что частый тик безопасен.
				srv.CheckRotations()
			}
		}
	}()

	go func() {
		<-ctx.Done()
		srv.Lock() // затереть DEK в памяти при остановке
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := httpSrv.Shutdown(shutCtx); err != nil {
			log.Printf("HTTP shutdown: %v", err)
		}
	}()

	status := "инициализирован"
	if !c.Exists() {
		status = "НЕ инициализирован — откройте UI и создайте контур"
	}
	log.Printf("foxholed слушает http://%s (loopback) · контур: %s · каталог: %s", *addr, status, *dir)
	rotMode := "локально в чат"
	if *rotationNotify {
		rotMode = "локально + XMPP на свой JID (плейнтекст)"
	}
	pinNote := ""
	if *transport == "xmpp" && *xmppCACert != "" {
		pinNote = " · CA XMPP закреплён: " + *xmppCACert
	}
	log.Printf("публикуйте этот адрес как Tor hidden service (см. deploy/). idle-timeout: %s · транспорт чата: %s%s", *idle, *transport, pinNote)
	log.Printf("напоминания о ротации: %s · предупреждать за %s", rotMode, *rotationLead)

	if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
	log.Println("остановлен.")
}

func defaultDir() string {
	if d := os.Getenv("FOXHOLE_DIR"); d != "" {
		return d
	}
	if x := os.Getenv("XDG_DATA_HOME"); x != "" {
		return filepath.Join(x, "foxhole")
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".local", "share", "foxhole")
}

// splitCSV разбивает строку по запятым, отбрасывая пустые/пробельные элементы.
func splitCSV(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// isLoopback проверяет, что host в addr — это loopback (127.0.0.0/8, ::1) или localhost.
func isLoopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
