package ninjaclient

import (
	"context"
	"crypto/sha1"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"
)

type deadlineConn struct {
	net.Conn
	deadlines []time.Time
}

func (c *deadlineConn) SetDeadline(d time.Time) error {
	c.deadlines = append(c.deadlines, d)
	return c.Conn.SetDeadline(d)
}

func TestDialUsesInjectedDialerAndClearsHandshakeDeadline(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, b, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		hash := sha1.Sum([]byte(r.Header.Get("Sec-WebSocket-Key") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		fmt.Fprintf(b, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", base64.StdEncoding.EncodeToString(hash[:]))
		b.Flush()
		io.Copy(io.Discard, c)
	}))
	defer server.Close()
	host, port, _ := net.SplitHostPort(server.Listener.Addr().String())
	p, _ := strconv.Atoi(port)
	var raw *deadlineConn
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := Dial(ctx, Config{Server: host, Port: uint16(p), ServerName: "localhost", SkipCertVerify: true, WSHost: "localhost", WSPath: "/test", UserPassword: "public-user", NodePassword: "public-node", PassPassword: "public-pass",
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			conn, err := (&net.Dialer{}).DialContext(ctx, network, address)
			if err != nil {
				return nil, err
			}
			raw = &deadlineConn{Conn: conn}
			return raw, nil
		}}, "example.com", 443)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if raw == nil || len(raw.deadlines) < 2 || raw.deadlines[0].IsZero() || !raw.deadlines[len(raw.deadlines)-1].IsZero() {
		t.Fatal("handshake deadline must be cleared before returning the connection")
	}
}
