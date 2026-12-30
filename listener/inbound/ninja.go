package inbound

import (
	"context"
	"errors"
	"io"
	stdlog "log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/mihomo/adapter/inbound"
	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/component/ca"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/transport/ninjacompat/ninjaserver"
	"github.com/metacubex/mihomo/transport/ninjacompat/wstransport"
	"github.com/metacubex/mihomo/transport/socks5"

	"github.com/metacubex/tls"
	"golang.org/x/net/netutil"
)

type NinjaOption struct {
	BaseOption
	Certificate    string `inbound:"certificate"`
	PrivateKey     string `inbound:"private-key"`
	WSPath         string `inbound:"ws-path,omitempty"`
	Password       string `inbound:"password"`
	NodePassword   string `inbound:"node-password"`
	PassPassword   string `inbound:"pass-password"`
	UDP            bool   `inbound:"udp,omitempty"`
	MaxConnections int    `inbound:"max-connections,omitempty"`
}

func (o NinjaOption) Equal(config C.InboundConfig) bool {
	return optionToString(o) == optionToString(config)
}

type Ninja struct {
	*Base
	config    *NinjaOption
	server    *ninjaserver.Server
	tlsConfig *tls.Config

	mu         sync.Mutex
	httpServer *http.Server
	serveDone  chan struct{}
	address    string
	active     map[net.Conn]struct{}
}

var _ C.InboundListener = (*Ninja)(nil)

func NewNinja(options *NinjaOption) (*Ninja, error) {
	o := *options
	if o.Listen == "" {
		o.Listen = "127.0.0.1"
	}
	if strings.TrimSpace(o.NameStr) == "" {
		return nil, errors.New("ninja: listener name is required")
	}
	if _, err := strconv.ParseUint(o.Port, 10, 16); err != nil {
		return nil, errors.New("ninja: expected a single TCP port")
	}
	if o.WSPath == "" {
		o.WSPath = "/"
	}
	if _, err := url.ParseRequestURI(o.WSPath); err != nil || !strings.HasPrefix(o.WSPath, "/") || strings.ContainsAny(o.WSPath, " #") {
		return nil, errors.New("ninja: invalid ws-path")
	}
	if o.MaxConnections < 0 {
		return nil, errors.New("ninja: invalid max-connections")
	}
	if o.MaxConnections == 0 {
		o.MaxConnections = 512
	}
	base, err := NewBase(&o.BaseOption)
	if err != nil {
		return nil, err
	}
	server, err := ninjaserver.New(o.Password, o.NodePassword, o.PassPassword, o.UDP)
	if err != nil {
		return nil, err
	}
	if o.Certificate == "" || o.PrivateKey == "" {
		return nil, errors.New("ninja: TLS certificate and private-key are required")
	}
	load, err := ca.NewTLSKeyPairLoader(o.Certificate, o.PrivateKey)
	if err != nil {
		// Do not include PEM data or credentials in configuration errors.
		return nil, errors.New("ninja: failed to load TLS certificate or private-key")
	}
	cfg := &tls.Config{
		MinVersion:     tls.VersionTLS12,
		NextProtos:     []string{"http/1.1"},
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return load() },
	}
	return &Ninja{Base: base, config: &o, server: server, tlsConfig: cfg, active: make(map[net.Conn]struct{})}, nil
}

func (n *Ninja) Config() C.InboundConfig { return n.config }
func (n *Ninja) Address() string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.address
}

func (n *Ninja) Listen(tunnel C.Tunnel) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.httpServer != nil {
		return errors.New("ninja: already listening")
	}
	raw, err := n.ListenConfig().Listen(context.Background(), "tcp", n.RawAddress())
	if err != nil {
		return err
	}
	listener := tls.NewListener(netutil.LimitListener(raw, n.config.MaxConnections), n.tlsConfig)
	srv := &http.Server{
		ReadHeaderTimeout: 10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       15 * time.Second,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          stdlog.New(io.Discard, "", 0),
	}
	srv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.RequestURI() != n.config.WSPath {
			http.NotFound(w, r)
			return
		}
		ws, err := wstransport.Accept(w, r)
		if err != nil {
			return
		}
		defer ws.Close()
		// http.Server.Close does not close hijacked WebSockets. Bind every
		// accepted session to this particular Listen/Close generation.
		n.mu.Lock()
		if n.httpServer != srv {
			n.mu.Unlock()
			return
		}
		n.active[ws] = struct{}{}
		n.mu.Unlock()
		defer func() {
			n.mu.Lock()
			delete(n.active, ws)
			n.mu.Unlock()
		}()
		n.handle(ws, tunnel)
	})
	n.address = listener.Addr().String()
	n.httpServer = srv
	done := make(chan struct{})
	n.serveDone = done
	go func() {
		defer close(done)
		if err := srv.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Errorln("Ninja[%s] listener failed: %v", n.Name(), err)
		}
	}()
	log.Infoln("Ninja[%s] proxy listening at: %s", n.Name(), n.address)
	return nil
}

func (n *Ninja) Close() error {
	n.mu.Lock()
	srv, active, done := n.httpServer, n.active, n.serveDone
	n.httpServer = nil
	n.serveDone = nil
	n.address = ""
	n.active = make(map[net.Conn]struct{})
	n.mu.Unlock()
	if srv == nil {
		return nil
	}
	for c := range active {
		_ = c.Close()
	}
	err := srv.Close()
	// Close may run before Serve has registered the listener. Wait until
	// Serve has released its socket so a reload can bind the same address.
	<-done
	return err
}

func (n *Ninja) handle(ws net.Conn, tunnel C.Tunnel) {
	if err := ws.SetDeadline(time.Now().Add(15 * time.Second)); err != nil {
		return
	}
	conn, err := n.server.Accept(ws)
	if err != nil {
		return
	}
	if err = ws.SetDeadline(time.Time{}); err != nil {
		return
	}
	host, port := conn.Destination()
	target := socks5.ParseAddr(net.JoinHostPort(host, strconv.Itoa(int(port))))
	if target == nil {
		return
	}
	additions := n.Additions()
	if !conn.IsUDP() {
		// The tunnel can cancel its asynchronous first-byte peek. Keep that
		// temporary deadline outside the authenticated record decoder.
		tunnel.HandleTCPConn(inbound.NewSocket(target, N.NewDeadlineConn(conn), C.NINJA, additions...))
		return
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return
	}
	peer := netip.AddrPortFrom(ip.Unmap(), port)
	// Distinct UDP associations must never share the tunnel's NAT key.
	source := N.NewCustomAddr(C.NINJA.String(), utils.NewUUIDV4().String(), ws.RemoteAddr())
	for {
		if err := conn.SetReadDeadline(time.Now().Add(2 * time.Minute)); err != nil {
			return
		}
		data, err := conn.ReadPacket()
		if err != nil {
			return
		}
		packet := &ninjaPacket{conn: conn, source: source, peer: peer, data: data}
		tunnel.HandleUDPPacket(inbound.NewPacket(target, packet, C.NINJA, additions...))
	}
}

type ninjaPacket struct {
	conn   *ninjaserver.Conn
	source net.Addr
	peer   netip.AddrPort
	data   []byte
}

func (p *ninjaPacket) Data() []byte        { return p.data }
func (p *ninjaPacket) Drop()               { p.data = nil }
func (p *ninjaPacket) LocalAddr() net.Addr { return p.source }
func (p *ninjaPacket) InAddr() net.Addr    { return p.conn.LocalAddr() }

func (p *ninjaPacket) WriteBack(data []byte, addr net.Addr) (int, error) {
	if addr != nil {
		a, ok := addr.(*net.UDPAddr)
		if !ok || a == nil {
			return 0, errors.New("ninja: invalid UDP source")
		}
		ap := a.AddrPort()
		if ap.Addr().Unmap() != p.peer.Addr() || ap.Port() != p.peer.Port() {
			// Ignore unsolicited peers without terminating the association.
			return 0, nil
		}
	}
	if err := p.conn.WritePacket(socks5.AddrFromStdAddrPort(p.peer), data); err != nil {
		return 0, err
	}
	return len(data), nil
}
