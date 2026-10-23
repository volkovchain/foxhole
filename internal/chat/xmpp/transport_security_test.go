package xmpp

import (
	"context"
	"net"
	"strconv"
	"testing"
	"time"

	"foxhole/internal/chat"
)

func TestConnectCannotBypassTorWithLegacyUseTorFalse(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted := make(chan struct{}, 1)
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			conn.Close()
			accepted <- struct{}{}
		}
	}()

	host, portText, _ := net.SplitHostPort(listener.Addr().String())
	port, _ := strconv.Atoi(portText)
	factory := Factory(Config{TorSOCKS: "127.0.0.1:1"})
	tr, err := factory(chat.Account{
		JID: "alice@example.invalid", Server: host, Port: port, UseTor: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	if _, err := tr.Connect(ctx); err == nil {
		t.Fatal("Connect unexpectedly succeeded without a Tor SOCKS proxy")
	}
	select {
	case <-accepted:
		t.Fatal("legacy UseTor=false opened a direct TCP connection")
	case <-time.After(50 * time.Millisecond):
	}
}
