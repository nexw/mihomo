// Package corewire models the observed AES-128-GCM Ninja TCP core protocol.
// This is research code: local differential tests and two authorized nodes
// validate the observed subset, not a complete Mihomo replacement.
package corewire

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"github.com/metacubex/blake3"
	"io"
	"net"
	"time"
)

func psk(password string) []byte {
	p := make([]byte, 16)
	blake3.DeriveKey(p, "de6dbaddc4e0dbaaeb65778b44e6fdac", []byte(password))
	return p
}
func subkey(key, salt []byte) []byte {
	p := make([]byte, 16)
	blake3.DeriveKey(p, "52386811679ea908c4a2b02f367c472c", append(append([]byte(nil), key...), salt...))
	return p
}
func makeAEAD(key []byte) (cipher.AEAD, error) {
	b, e := aes.NewCipher(key)
	if e != nil {
		return nil, e
	}
	return cipher.NewGCM(b)
}
func advance(n *[12]byte) {
	for i := range n {
		n[i]++
		if n[i] != 0 {
			return
		}
	}
}

type Request struct {
	r       io.Reader
	a       cipher.AEAD
	n       [12]byte
	b       []byte
	err     error
	Host    string
	Port    uint16
	Salt    [16]byte
	Command byte
}

func NewRequest(r io.Reader, userPassword, nodePassword string) (*Request, error) {
	d := &Request{r: r}
	if _, e := io.ReadFull(r, d.Salt[:]); e != nil {
		return nil, e
	}
	var auth [16]byte
	if _, e := io.ReadFull(r, auth[:]); e != nil {
		return nil, e
	}
	user := psk(userPassword)
	node := psk(nodePassword)
	idkey := make([]byte, 16)
	blake3.DeriveKey(idkey, "e14d197ae519bdd2d9a75ae94df7e208", append(node, d.Salt[:]...))
	block, e := aes.NewCipher(idkey)
	if e != nil {
		return nil, e
	}
	var id [16]byte
	block.Decrypt(id[:], auth[:])
	sum := blake3.Sum512(user)
	if !bytes.Equal(id[:], sum[:16]) {
		return nil, errors.New("core identity mismatch")
	}
	d.a, e = makeAEAD(subkey(user, d.Salt[:]))
	if e != nil {
		return nil, e
	}
	h, e := d.open(12)
	if e != nil {
		return nil, e
	}
	if h[0] != 0 || (h[1] != 1 && h[1] != 2) {
		return nil, errors.New("unsupported core request version/command")
	}
	d.Command = h[1]
	body, e := d.open(int(binary.BigEndian.Uint16(h[10:])))
	if e != nil {
		return nil, e
	}
	br := bytes.NewReader(body)
	var typ [1]byte
	if _, e = io.ReadFull(br, typ[:]); e != nil {
		return nil, e
	}
	switch typ[0] {
	case 1:
		var ip [4]byte
		if _, e = io.ReadFull(br, ip[:]); e != nil {
			return nil, e
		}
		d.Host = net.IP(ip[:]).String()
	case 3:
		var n [1]byte
		if _, e = io.ReadFull(br, n[:]); e != nil {
			return nil, e
		}
		b := make([]byte, n[0])
		if _, e = io.ReadFull(br, b); e != nil {
			return nil, e
		}
		d.Host = string(b)
	case 4:
		var ip [16]byte
		if _, e = io.ReadFull(br, ip[:]); e != nil {
			return nil, e
		}
		d.Host = net.IP(ip[:]).String()
	default:
		return nil, errors.New("unknown address type")
	}
	var port [2]byte
	if _, e = io.ReadFull(br, port[:]); e != nil {
		return nil, e
	}
	d.Port = binary.BigEndian.Uint16(port[:])
	var pad [2]byte
	if _, e = io.ReadFull(br, pad[:]); e != nil {
		return nil, e
	}
	n := int(binary.BigEndian.Uint16(pad[:]))
	if n > br.Len() {
		return nil, errors.New("core first padding exceeds payload")
	}
	br.Seek(int64(n), io.SeekCurrent)
	d.b = make([]byte, br.Len())
	io.ReadFull(br, d.b)
	return d, nil
}
func (d *Request) open(n int) ([]byte, error) {
	b := make([]byte, n+16)
	if _, e := io.ReadFull(d.r, b); e != nil {
		if e == io.EOF {
			e = io.ErrUnexpectedEOF
		}
		return nil, e
	}
	p, e := d.a.Open(nil, d.n[:], b, nil)
	if e == nil {
		advance(&d.n)
	}
	return p, e
}
func (d *Request) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if d.err != nil {
		return 0, d.err
	}
	for len(d.b) == 0 {
		h, e := d.open(4)
		if e != nil {
			d.err = e
			return 0, e
		}
		n := int(binary.BigEndian.Uint16(h[:2]))
		pad := int(binary.BigEndian.Uint16(h[2:]))
		if pad > n {
			d.err = errors.New("core padding exceeds chunk")
			return 0, d.err
		}
		b, e := d.open(n)
		if e != nil {
			d.err = e
			return 0, e
		}
		d.b = b[:n-pad]
	}
	n := copy(p, d.b)
	d.b = d.b[n:]
	return n, nil
}

// WriteResponse emits the observed client-facing response direction. Metadata
// fields outside lengths are experimental and are not validated by a real server.
func WriteResponse(w io.Writer, password string, requestSalt [16]byte, data []byte) error {
	var salt [16]byte
	if _, e := io.ReadFull(rand.Reader, salt[:]); e != nil {
		return e
	}
	a, e := makeAEAD(subkey(psk(password), salt[:]))
	if e != nil {
		return e
	}
	if e = writeAll(w, salt[:]); e != nil {
		return e
	}
	var nonce [12]byte
	first := true
	for len(data) > 0 || first {
		n := len(data)
		if n > 60000 {
			n = 60000
		}
		var header []byte
		if first {
			header = make([]byte, 29)
			header[0] = 1
			binary.BigEndian.PutUint64(header[1:9], uint64(time.Now().UnixMilli()))
			copy(header[9:25], requestSalt[:])
			binary.BigEndian.PutUint16(header[25:27], uint16(n))
		} else {
			header = make([]byte, 4)
			binary.BigEndian.PutUint16(header[:2], uint16(n))
		}
		b := a.Seal(nil, nonce[:], header, nil)
		advance(&nonce)
		b = append(b, a.Seal(nil, nonce[:], data[:n], nil)...)
		advance(&nonce)
		if e = writeAll(w, b); e != nil {
			return e
		}
		data = data[n:]
		first = false
	}
	return nil
}
func writeAll(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, e := w.Write(b)
		if n < 0 || n > len(b) {
			return io.ErrShortWrite
		}
		if e != nil {
			return e
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}
