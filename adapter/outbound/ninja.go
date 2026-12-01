package outbound

import (
	"context"
	"errors"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/transport/ninjacompat/ninjaclient"
	"net"
	"strconv"
)

type Ninja struct {
	*Base
	option NinjaOption
	config ninjaclient.Config
}
type NinjaPassOpts struct {
	ProxyMode        bool   `proxy:"proxy-mode,omitempty"`
	ProxyAddr        string `proxy:"proxy-addr,omitempty"`
	ProxyPort        int    `proxy:"proxy-port,omitempty"`
	Method           string `proxy:"method,omitempty"`
	Password         string `proxy:"password,omitempty"`
	PaddingMode      string `proxy:"padding-mode,omitempty"`
	PaddingMin       int    `proxy:"padding-min,omitempty"`
	PaddingRandomMax int    `proxy:"padding-random-max,omitempty"`
}
type NinjaWSOpts struct {
	Path    string            `proxy:"path,omitempty"`
	Headers map[string]string `proxy:"headers,omitempty"`
}
type NinjaOption struct {
	PassVersion       int            `proxy:"passversion,omitempty"`
	ClientFingerprint string         `proxy:"client-fingerprint,omitempty"`
	RealityOpts       map[string]any `proxy:"reality-opts,omitempty"`
	BasicOption
	Name           string        `proxy:"name,omitempty"`
	Server         string        `proxy:"server,omitempty"`
	Port           int           `proxy:"port,omitempty"`
	Method         string        `proxy:"method,omitempty"`
	Password       string        `proxy:"password,omitempty"`
	NodePassword   string        `proxy:"node-password,omitempty"`
	Plain          bool          `proxy:"ninja-plain,omitempty"`
	TLS            bool          `proxy:"tls,omitempty"`
	Pass           bool          `proxy:"pass,omitempty"`
	Network        string        `proxy:"network,omitempty"`
	UDP            bool          `proxy:"udp,omitempty"`
	SkipCertVerify bool          `proxy:"skip-cert-verify,omitempty"`
	ServerName     string        `proxy:"servername,omitempty"`
	PassOpts       NinjaPassOpts `proxy:"pass-opts,omitempty"`
	WSOpts         NinjaWSOpts   `proxy:"ws-opts,omitempty"`
}

func NewNinja(o NinjaOption) (*Ninja, error) {
	if o.PassVersion > 1 || o.ClientFingerprint != "" || len(o.RealityOpts) > 0 || o.PassOpts.ProxyMode || o.PassOpts.ProxyAddr != "" || o.PassOpts.ProxyPort != 0 {
		return nil, errors.New("ninja: unsupported transport/authentication variant")
	}
	for k := range o.WSOpts.Headers {
		if k != "Host" {
			return nil, errors.New("ninja: unsupported WS headers")
		}
	}
	if !o.Plain {
		return nil, errors.New("ninja: unresolved node; PASS-INFO or explicit ninja-plain is required")
	}
	if o.Method != "aes-128-gcm" || o.PassOpts.Method != "aes-128-gcm" || !o.TLS || !o.Pass || o.Network != "ws" {
		return nil, errors.New("ninja: only AES-128-GCM TLS/WS/pass is supported")
	}
	if o.Password == "" || o.NodePassword == "" || o.PassOpts.Password == "" || o.Server == "" || o.Port < 1 || o.Port > 65535 {
		return nil, errors.New("ninja: missing identity or invalid endpoint")
	}
	if o.PassOpts.PaddingMode != "" && o.PassOpts.PaddingMode != "min_random" {
		return nil, errors.New("ninja: unsupported padding mode")
	}
	if o.PassOpts.PaddingMin < 0 || o.PassOpts.PaddingMin > 4096 || o.PassOpts.PaddingRandomMax < 0 || o.PassOpts.PaddingRandomMax > 4096 {
		return nil, errors.New("ninja: padding outside supported bounds")
	}
	host := o.ServerName
	if host == "" {
		host = o.Server
	}
	wsHost := o.WSOpts.Headers["Host"]
	if wsHost == "" {
		wsHost = host
	}
	path := o.WSOpts.Path
	if path == "" {
		path = "/"
	}
	t := &Ninja{Base: NewBase(BaseOption{Name: o.Name, Addr: net.JoinHostPort(o.Server, strconv.Itoa(o.Port)), Type: C.Ninja, ProviderName: o.ProviderName, UDP: o.UDP, TFO: o.TFO, MPTCP: o.MPTCP, Interface: o.Interface, RoutingMark: o.RoutingMark, Prefer: o.IPVersion}), option: o}
	t.dialer = o.NewDialer(t.DialOptions())
	t.config = ninjaclient.Config{Server: o.Server, Port: uint16(o.Port), ServerName: host, SkipCertVerify: o.SkipCertVerify, WSHost: wsHost, WSPath: path, UserPassword: o.Password, NodePassword: o.NodePassword, PassPassword: o.PassOpts.Password, PaddingMin: o.PassOpts.PaddingMin, PaddingRandomMax: o.PassOpts.PaddingRandomMax, DialContext: t.dialer.DialContext}
	return t, nil
}
func (t *Ninja) DialContext(ctx context.Context, m *C.Metadata) (C.Conn, error) {
	c, e := ninjaclient.Dial(ctx, t.config, m.String(), m.DstPort)
	if e != nil {
		return nil, e
	}
	return NewConn(c, t), nil
}
func (t *Ninja) SupportUOT() bool { return true }
func (t *Ninja) ListenPacketContext(ctx context.Context, m *C.Metadata) (C.PacketConn, error) {
	if !t.SupportUDP() {
		return nil, C.ErrNotSupport
	}
	if e := t.ResolveUDP(ctx, m); e != nil {
		return nil, e
	}
	c, e := ninjaclient.DialPacket(ctx, t.config, m.DstIP.String(), m.DstPort)
	if e != nil {
		return nil, e
	}
	p := &ninjaPacket{Conn: c, target: net.JoinHostPort(m.DstIP.String(), strconv.Itoa(int(m.DstPort)))}
	return NewPacketConn(p, t), nil
}

type ninjaPacket struct {
	*ninjaclient.Conn
	target string
}

func (p *ninjaPacket) ReadFrom(b []byte) (int, net.Addr, error) {
	data, h, port, e := p.ReadPacket()
	if e != nil {
		return 0, nil, e
	}
	addr := &net.UDPAddr{IP: net.ParseIP(h), Port: int(port)}
	if len(data) > len(b) {
		return 0, addr, errors.New("ninja: datagram receive buffer too small")
	}
	return copy(b, data), addr, nil
}
func (p *ninjaPacket) WriteTo(b []byte, a net.Addr) (int, error) {
	if a == nil || a.String() != p.target {
		return 0, C.ErrNotSupport
	}
	return p.WritePacket(b)
}
func (t *Ninja) ProxyInfo() C.ProxyInfo {
	i := t.Base.ProxyInfo()
	i.DialerProxy = t.option.DialerProxy
	return i
}
