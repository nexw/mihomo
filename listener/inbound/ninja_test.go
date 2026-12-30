package inbound_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/listener/inbound"
	"github.com/metacubex/mihomo/transport/ninjacompat/ninjaclient"
	"github.com/stretchr/testify/require"
)

func ninjaOptions() inbound.NinjaOption {
	return inbound.NinjaOption{
		BaseOption:  inbound.BaseOption{NameStr: "test-ninja", Port: "0", SpecialRules: "test-rules"},
		Certificate: tlsCertificate, PrivateKey: tlsPrivateKey, WSPath: "/test",
		Password: "test-user", NodePassword: "test-node", PassPassword: "test-pass",
	}
}

func listenNinja(t *testing.T, tun *TestTunnel, udp bool) (*inbound.Ninja, ninjaclient.Config) {
	t.Helper()
	o := ninjaOptions()
	o.UDP = udp
	s, err := inbound.NewNinja(&o)
	require.NoError(t, err)
	require.NoError(t, s.Listen(tun))
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	addr, err := netip.ParseAddrPort(s.Address())
	require.NoError(t, err)
	require.True(t, addr.Addr().IsLoopback())
	return s, ninjaclient.Config{
		Server: addr.Addr().String(), Port: addr.Port(), WSPath: o.WSPath,
		WSHost: "localhost", ServerName: "localhost", SkipCertVerify: true, // ephemeral in-memory fixture
		UserPassword: o.Password, NodePassword: o.NodePassword, PassPassword: o.PassPassword,
		PaddingMin: 1024, PaddingRandomMax: 32,
	}
}

func dialNinja(t *testing.T, cfg ninjaclient.Config, host string) *ninjaclient.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := ninjaclient.Dial(ctx, cfg, host, 9090)
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })
	require.NoError(t, c.SetDeadline(time.Now().Add(5*time.Second)))
	return c
}

func requireNinjaClosed(t *testing.T, c net.Conn) {
	t.Helper()
	n, err := c.Read(make([]byte, 1))
	require.Zero(t, n)
	require.Error(t, err)
	var timeout net.Error
	if errors.As(err, &timeout) {
		require.False(t, timeout.Timeout(), "peer should actively close the session")
	}
}

func TestNinjaRejectsInvalidOptions(t *testing.T) {
	for name, change := range map[string]func(*inbound.NinjaOption){
		"no-name":      func(o *inbound.NinjaOption) { o.NameStr = "" },
		"range":        func(o *inbound.NinjaOption) { o.Port = "1-2" },
		"invalid-port": func(o *inbound.NinjaOption) { o.Port = "65536" },
		"no-tls":       func(o *inbound.NinjaOption) { o.Certificate = "" },
		"no-key":       func(o *inbound.NinjaOption) { o.PrivateKey = "" },
		"invalid-path": func(o *inbound.NinjaOption) { o.WSPath = "test" },
		"connections":  func(o *inbound.NinjaOption) { o.MaxConnections = -1 },
		"user":         func(o *inbound.NinjaOption) { o.Password = "  " },
		"node":         func(o *inbound.NinjaOption) { o.NodePassword = "" },
		"pass":         func(o *inbound.NinjaOption) { o.PassPassword = "" },
	} {
		t.Run(name, func(t *testing.T) {
			o := ninjaOptions()
			change(&o)
			_, err := inbound.NewNinja(&o)
			require.Error(t, err)
			require.NotContains(t, err.Error(), "test-user")
		})
	}
}

func TestNinjaAccessChecksBeforeRouting(t *testing.T) {
	var forwarded atomic.Int32
	fake := &TestTunnel{
		HandleTCPConnFn:   func(net.Conn, *C.Metadata) { forwarded.Add(1) },
		HandleUDPPacketFn: func(p C.UDPPacket, _ *C.Metadata) { forwarded.Add(1); p.Drop() },
	}
	_, config := listenNinja(t, fake, false)
	for name, change := range map[string]func(*ninjaclient.Config){
		"user":         func(c *ninjaclient.Config) { c.UserPassword = "different" },
		"node":         func(c *ninjaclient.Config) { c.NodePassword = "different" },
		"pass":         func(c *ninjaclient.Config) { c.PassPassword = "different" },
		"udp-disabled": func(c *ninjaclient.Config) { c.PacketMode = true },
	} {
		t.Run(name, func(t *testing.T) {
			cfg := config
			change(&cfg)
			c := dialNinja(t, cfg, "127.0.0.1")
			_, _ = c.Write([]byte("test"))
			requireNinjaClosed(t, c)
		})
	}
	config.WSPath += "/wrong"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := ninjaclient.Dial(ctx, config, "127.0.0.1", 9090)
	if c != nil {
		_ = c.Close()
	}
	require.Error(t, err)
	require.Zero(t, forwarded.Load())
}

func TestNinjaTCPAndClose(t *testing.T) {
	metadata := make(chan *C.Metadata, 1)
	done := make(chan struct{})
	tun := &TestTunnel{HandleTCPConnFn: func(c net.Conn, m *C.Metadata) {
		defer close(done)
		metadata <- m
		_, _ = c.Write([]byte("welcome"))
		_, _ = io.Copy(c, c)
	}}
	s, cfg := listenNinja(t, tun, false)
	require.Error(t, s.Listen(tun))
	c := dialNinja(t, cfg, "example.test")
	require.True(t, c.NeedHandshake())
	_, err := c.Write(nil)
	require.NoError(t, err)
	require.False(t, c.NeedHandshake())
	greeting := make([]byte, 7)
	_, err = io.ReadFull(c, greeting)
	require.NoError(t, err)
	require.Equal(t, "welcome", string(greeting))
	m := <-metadata
	require.Equal(t, C.NINJA, m.Type)
	require.Equal(t, "test-ninja", m.InName)
	require.Equal(t, "test-rules", m.SpecialRules)
	require.Equal(t, "example.test", m.Host)
	require.Equal(t, uint16(9090), m.DstPort)
	payload := bytes.Repeat([]byte("hello"), 13000)
	_, err = c.Write(payload)
	require.NoError(t, err)
	got := make([]byte, len(payload))
	_, err = io.ReadFull(c, got)
	require.NoError(t, err)
	require.True(t, bytes.Equal(payload, got))
	addr := s.Address()
	require.NoError(t, s.Close())
	requireNinjaClosed(t, c)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("active connection did not close")
	}
	free, err := net.Listen("tcp", addr)
	require.NoError(t, err)
	_ = free.Close()
	require.NoError(t, s.Listen(tun))
	require.NoError(t, s.Close())
}

func TestNinjaFixedUDP(t *testing.T) {
	ids := make(chan string, 4)
	tun := &TestTunnel{HandleUDPPacketFn: func(p C.UDPPacket, m *C.Metadata) {
		defer p.Drop()
		if m.Type != C.NINJA || m.InName != "test-ninja" || m.NetWork != C.UDP {
			return
		}
		ids <- p.LocalAddr().String()
		other := &net.UDPAddr{IP: net.ParseIP("::1"), Port: 9999}
		_, _ = p.WriteBack([]byte("unexpected"), other)
		_, _ = p.WriteBack(p.Data(), m.UDPAddr())
	}}
	_, cfg := listenNinja(t, tun, true)
	cfg.PacketMode = true
	sources := make(map[string]bool)
	for i := 0; i < 2; i++ {
		c := dialNinja(t, cfg, "::1")
		require.False(t, c.NeedHandshake())
		for _, p := range [][]byte{nil, []byte("test")} {
			_, err := c.WritePacket(p)
			require.NoError(t, err)
			got, host, port, err := c.ReadPacket()
			require.NoError(t, err)
			require.True(t, bytes.Equal(got, p))
			require.Equal(t, "::1", host)
			require.Equal(t, uint16(9090), port)
			sources[<-ids] = true
		}
	}
	require.Len(t, sources, 2)
}
