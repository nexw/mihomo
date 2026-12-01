package ninjaconfig

import (
	"bytes"
	"compress/flate"
	"encoding/base64"
	"encoding/json"
	"github.com/metacubex/mihomo/common/yaml"
	"math/big"
	"testing"
)

func encode(b []byte, a string) string {
	n := new(big.Int).SetBytes(b)
	base := big.NewInt(int64(len(a)))
	var out []byte
	for n.Sign() > 0 {
		q, r := new(big.Int), new(big.Int)
		q.QuoRem(n, base, r)
		out = append([]byte{a[r.Int64()]}, out...)
		n = q
	}
	return string(out)
}
func fixture(t *testing.T) []byte {
	pw := "public-user"
	id := "1"
	var buf bytes.Buffer
	w, _ := flate.NewWriter(&buf, flate.DefaultCompression)
	w.Write([]byte("public-node\x1f10089#"))
	w.Close()
	token := encode(xor(buf.Bytes(), id), alphabet(alpha69, pw))
	alias, _ := decode(id, alphabet(alpha36, pw))
	match := latin1(xor(alias, pw+":16294")) + ".invalid"
	info := map[string]any{"set": map[string]any{"tls": true, "network": "ws"}, "replace": []any{map[string]any{"match": map[string]any{"server": match}, "replace": map[string]any{"server": "127.0.0.1"}}}}
	b, _ := json.Marshal(info)
	nodes, _ := yaml.Marshal(map[string]any{"proxies": []map[string]any{{"name": "public-test", "type": "ninja", "server": "n-1.invalid", "port": 16294, "password": pw, "node_password": token}}})
	return append([]byte("#!PASS-INFO "+base64.StdEncoding.EncodeToString(xor(b, "ninja-pass-info"))+"\n"), nodes...)
}
func TestRestoreMainAndProviderDocument(t *testing.T) {
	b := fixture(t)
	for _, kind := range []string{"main", "provider"} {
		out, e := Normalize(b)
		if e != nil {
			t.Fatal(kind, e)
		}
		var doc struct {
			Proxies []map[string]any `yaml:"proxies"`
		}
		if e = yaml.Unmarshal(out, &doc); e != nil {
			t.Fatal(e)
		}
		n := doc.Proxies[0]
		if n["server"] != "127.0.0.1" || n["port"] != 18011 || n["node_password"] != "public-node" || n["tls"] != true || n["ninja-plain"] != true {
			t.Fatal("incorrect normalization")
		}
		again, e := Normalize(out)
		if e != nil {
			t.Fatal(e)
		}
		if !bytes.Equal(again, out) {
			t.Fatal("normalization not idempotent")
		}
	}
}
func TestMissingHeaderFailsWithoutLeakingIdentity(t *testing.T) {
	b := fixture(t)
	b = b[bytes.IndexByte(b, '\n')+1:]
	_, e := Normalize(b)
	if e == nil {
		t.Fatal("accepted unresolved ninja")
	}
	if bytes.Contains([]byte(e.Error()), []byte("public-user")) {
		t.Fatal("identity leaked")
	}
}
func TestOtherProtocolsUnchanged(t *testing.T) {
	b := []byte("proxies:\n - {name: direct, type: direct}\n")
	out, e := Normalize(b)
	if e != nil || !bytes.Equal(out, b) {
		t.Fatal("changed unrelated config")
	}
}
