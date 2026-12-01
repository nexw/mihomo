// Package ninjaconfig restores Ninja subscription nodes before either main
// config or provider parsing. State is document-scoped, never process-global.
package ninjaconfig

import (
	"bytes"
	"compress/flate"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/metacubex/mihomo/common/yaml"
	"io"
	"math/big"
	"sort"
	"strconv"
	"strings"
)

const alpha69 = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ@#$%^&*"
const alpha36 = "0123456789abcdefghijklmnopqrstuvwxyz"

func xor(data []byte, key string) []byte {
	h := sha256.Sum256([]byte(key))
	out := make([]byte, len(data))
	for i, b := range data {
		out[i] = b ^ h[i%32]
	}
	return out
}
func alphabet(s, salt string) string {
	b := []byte(s)
	sort.Slice(b, func(i, j int) bool {
		a := sha256.Sum256([]byte(salt + "|" + string(b[i])))
		c := sha256.Sum256([]byte(salt + "|" + string(b[j])))
		return bytes.Compare(a[:], c[:]) < 0
	})
	return string(b)
}
func decode(s, alphabet string) ([]byte, error) {
	if len(s) > 8192 {
		return nil, errors.New("node token too large")
	}
	n := new(big.Int)
	base := big.NewInt(int64(len(alphabet)))
	for _, c := range s {
		i := strings.IndexRune(alphabet, c)
		if i < 0 {
			return nil, errors.New("invalid node token")
		}
		n.Mul(n, base)
		n.Add(n, big.NewInt(int64(i)))
	}
	return n.Bytes(), nil
}
func text(v any) string { s, _ := v.(string); return s }
func number(v any) (int, error) {
	switch n := v.(type) {
	case int:
		return n, nil
	case float64:
		if n != float64(int(n)) {
			return 0, errors.New("fractional port")
		}
		return int(n), nil
	case string:
		return strconv.Atoi(n)
	}
	return 0, errors.New("invalid port")
}
func latin1(b []byte) string {
	r := make([]rune, len(b))
	for i, v := range b {
		r[i] = rune(v)
	}
	return string(r)
}
func restore(n map[string]any, replace map[string]string) error {
	server := text(n["server"])
	pw := text(n["password"])
	token := text(n["node_password"])
	if token == "" {
		token = text(n["node-password"])
	}
	label, rest, ok := strings.Cut(server, ".")
	if !ok || pw == "" || token == "" {
		return errors.New("missing encoded identity")
	}
	id := label
	if _, v, ok := strings.Cut(label, "-"); ok {
		id = v
	}
	payload, e := decode(token, alphabet(alpha69, pw))
	if e != nil {
		return e
	}
	r := flate.NewReader(bytes.NewReader(xor(payload, id)))
	plain, e := io.ReadAll(io.LimitReader(r, 16385))
	r.Close()
	if e != nil || len(plain) > 16384 {
		return errors.New("invalid encoded node payload")
	}
	parts := strings.SplitN(latin1(plain), "#", 2)
	head := strings.SplitN(parts[0], "\x1f", 2)
	if len(head) != 2 || head[0] == "" {
		return errors.New("invalid node identity payload")
	}
	suffix := ""
	if len(parts) > 1 {
		suffix = parts[1]
	}
	port, e := number(n["port"])
	if e != nil || port < 1 || port+1717 > 65535 {
		return errors.New("invalid encoded endpoint")
	}
	alias, e := decode(id+suffix, alphabet(alpha36, pw))
	if e != nil {
		return e
	}
	name := strings.TrimRight(latin1(xor(alias, pw+":"+strconv.Itoa(port))), "\x00") + "." + rest
	if v, ok := replace[name]; ok {
		name = v
	}
	n["server"] = name
	n["port"] = port + 1717
	delete(n, "node-password")
	n["node_password"] = head[0]
	n["ninja-plain"] = true
	return nil
}
func Normalize(buf []byte) ([]byte, error) {
	var document map[string]any
	if e := yaml.Unmarshal(buf, &document); e != nil {
		return buf, nil
	}
	raw, ok := document["proxies"].([]any)
	if !ok {
		return buf, nil
	}
	has := false
	for _, v := range raw {
		if n, ok := v.(map[string]any); ok && text(n["type"]) == "ninja" {
			has = true
		}
	}
	if !has {
		return buf, nil
	}
	var info struct {
		Set     map[string]any `json:"set"`
		Replace []struct {
			Match struct {
				Server string `json:"server"`
			} `json:"match"`
			Replacement struct {
				Server string `json:"server"`
			} `json:"replace"`
		} `json:"replace"`
	}
	found := false
	for _, line := range strings.Split(string(buf), "\n") {
		if strings.HasPrefix(line, "#!PASS-INFO ") {
			if found {
				return nil, errors.New("ninja: duplicate PASS-INFO")
			}
			encoded := strings.TrimSpace(strings.TrimPrefix(line, "#!PASS-INFO "))
			if len(encoded) > 1<<20 {
				return nil, errors.New("ninja: PASS-INFO too large")
			}
			b, e := base64.StdEncoding.DecodeString(encoded)
			if e != nil {
				return nil, errors.New("ninja: invalid PASS-INFO encoding")
			}
			if e = json.Unmarshal(xor(b, "ninja-pass-info"), &info); e != nil {
				return nil, errors.New("ninja: invalid PASS-INFO payload")
			}
			found = true
		}
	}
	replacements := map[string]string{}
	for _, r := range info.Replace {
		replacements[r.Match.Server] = r.Replacement.Server
	}
	for i, v := range raw {
		n, ok := v.(map[string]any)
		if !ok || text(n["type"]) != "ninja" {
			continue
		}
		if plain, _ := n["ninja-plain"].(bool); plain {
			continue
		}
		if !found {
			return nil, fmt.Errorf("ninja node %d: PASS-INFO missing; explicit ninja-plain is required for decoded nodes", i)
		}
		if e := restore(n, replacements); e != nil {
			return nil, fmt.Errorf("ninja node %d: encoded node restoration failed", i)
		}
		for k, v := range info.Set {
			n[k] = v
		}
	}
	out, e := yaml.Marshal(document)
	if e != nil {
		return nil, errors.New("ninja: normalized configuration encoding failed")
	}
	return out, nil
}
