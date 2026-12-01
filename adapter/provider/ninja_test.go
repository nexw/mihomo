package provider

import (
	C "github.com/metacubex/mihomo/constant"
	"testing"
)

func TestNinjaProviderRegisteredAndMalformedFails(t *testing.T) {
	parse, e := NewProxiesParser("public-provider", nil, "", "", "", "", overrideSchema{}, "")
	if e != nil {
		t.Fatal(e)
	}
	b := []byte(`proxies:
 - name: public-test
   type: ninja
   ninja-plain: true
   server: 127.0.0.1
   port: 18011
   method: aes-128-gcm
   password: public-user
   node_password: public-node
   network: ws
   tls: true
   pass: true
   pass-opts: {method: aes-128-gcm, password: public-pass}
   ws-opts: {path: /test}
`)
	proxies, e := parse(b)
	if e != nil {
		t.Fatal(e)
	}
	if len(proxies) != 1 || proxies[0].Type() != C.Ninja || proxies[0].Adapter().ProxyInfo().ProviderName != "public-provider" {
		t.Fatal("provider silently lost Ninja node")
	}
	defer proxies[0].Adapter().Close()
	bad := []byte("proxies:\n - {name: unresolved, type: ninja, server: n-1.invalid}\n")
	if p, e := parse(bad); e == nil || len(p) != 0 {
		t.Fatal("bad provider did not fail explicitly")
	}
}
