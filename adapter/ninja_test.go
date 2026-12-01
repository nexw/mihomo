package adapter

import (
	C "github.com/metacubex/mihomo/constant"
	"testing"
)

func TestNinjaRegisteredAndRejectsUnresolved(t *testing.T) {
	m := map[string]any{"name": "public-test", "type": "ninja", "server": "127.0.0.1", "port": 18011, "method": "aes-128-gcm", "password": "public-user", "node_password": "public-node", "ninja-plain": true, "tls": true, "pass": true, "network": "ws", "udp": true, "pass-opts": map[string]any{"method": "aes-128-gcm", "password": "public-pass", "padding_mode": "min_random", "padding_min": 64, "padding_random_max": 256}, "ws-opts": map[string]any{"path": "/test", "headers": map[string]any{"Host": "localhost"}}}
	p, e := ParseProxy(m)
	if e != nil {
		t.Fatal(e)
	}
	defer p.Adapter().Close()
	if p.Type() != C.Ninja || p.Type().String() != "Ninja" || !p.SupportUDP() {
		t.Fatal("wrong registered type/capabilities")
	}
	delete(m, "ninja-plain")
	if _, e = ParseProxy(m); e == nil {
		t.Fatal("accepted unresolved identity")
	}
}
