package corewire

import (
	"bytes"
	"crypto/aes"
	"encoding/binary"
	"github.com/metacubex/blake3"
	"io"
	"testing"
)

func requestFixture(user, node string, first, second []byte) []byte {
	salt := bytes.Repeat([]byte{7}, 16)
	u := psk(user)
	n := psk(node)
	idkey := make([]byte, 16)
	blake3.DeriveKey(idkey, "e14d197ae519bdd2d9a75ae94df7e208", append(n, salt...))
	block, _ := aes.NewCipher(idkey)
	sum := blake3.Sum512(u)
	auth := make([]byte, 16)
	block.Encrypt(auth, sum[:16])
	a, _ := makeAEAD(subkey(u, salt))
	var nonce [12]byte
	body := []byte{1, 127, 0, 0, 1, 0x46, 0xa0, 0, 3, 9, 8, 7}
	body = append(body, first...)
	h := make([]byte, 12)
	h[1] = 1
	binary.BigEndian.PutUint16(h[10:], uint16(len(body)))
	out := append(salt, auth...)
	out = append(out, a.Seal(nil, nonce[:], h, nil)...)
	advance(&nonce)
	out = append(out, a.Seal(nil, nonce[:], body, nil)...)
	advance(&nonce)
	h = make([]byte, 4)
	binary.BigEndian.PutUint16(h[:2], uint16(len(second)+2))
	binary.BigEndian.PutUint16(h[2:], 2)
	out = append(out, a.Seal(nil, nonce[:], h, nil)...)
	advance(&nonce)
	out = append(out, a.Seal(nil, nonce[:], append(bytes.Clone(second), 8, 9), nil)...)
	return out
}
func TestRequestAuthenticationAndStream(t *testing.T) {
	wire := requestFixture("public-user", "public-node", []byte("first"), []byte("second"))
	d, err := NewRequest(bytes.NewReader(wire), "public-user", "public-node")
	if err != nil {
		t.Fatal(err)
	}
	if d.Host != "127.0.0.1" || d.Port != 18080 {
		t.Fatal("wrong destination")
	}
	got := make([]byte, 11)
	if _, err = io.ReadFull(d, got); err != nil || string(got) != "firstsecond" {
		t.Fatal(string(got), err)
	}
	for _, pair := range [][2]string{{"bad", "public-node"}, {"public-user", "bad"}} {
		if _, err = NewRequest(bytes.NewReader(wire), pair[0], pair[1]); err == nil {
			t.Fatal("accepted wrong identity")
		}
	}
}
func TestRequestCorruptionAndTruncation(t *testing.T) {
	wire := requestFixture("public-user", "public-node", []byte("first"), nil)
	for _, i := range []int{0, 16, 32, 59, 60, 76} {
		b := bytes.Clone(wire)
		b[i] ^= 1
		if _, err := NewRequest(bytes.NewReader(b), "public-user", "public-node"); err == nil {
			t.Fatal("accepted corrupt first packet", i)
		}
	}
	for _, n := range []int{0, 15, 31, 59, 60} {
		if _, err := NewRequest(bytes.NewReader(wire[:n]), "public-user", "public-node"); err == nil {
			t.Fatal("accepted truncated first packet", n)
		}
	}
}
func TestResponseFirstAndFollowingBlocks(t *testing.T) {
	var out bytes.Buffer
	data := bytes.Repeat([]byte("abcdefg"), 10000)
	if err := WriteResponse(&out, "public-user", [16]byte{}, data); err != nil {
		t.Fatal(err)
	}
	b := out.Bytes()
	a, _ := makeAEAD(subkey(psk("public-user"), b[:16]))
	var nonce [12]byte
	off := 16
	var got []byte
	for i := 0; off < len(b); i++ {
		hs := 4
		if i == 0 {
			hs = 29
		}
		h, err := a.Open(nil, nonce[:], b[off:off+hs+16], nil)
		if err != nil {
			t.Fatal(err)
		}
		advance(&nonce)
		off += hs + 16
		pos := 0
		if i == 0 {
			pos = 25
		}
		n := int(binary.BigEndian.Uint16(h[pos : pos+2]))
		p, err := a.Open(nil, nonce[:], b[off:off+n+16], nil)
		if err != nil {
			t.Fatal(err)
		}
		advance(&nonce)
		off += n + 16
		got = append(got, p...)
	}
	if !bytes.Equal(got, data) {
		t.Fatal("response data mismatch")
	}
}
