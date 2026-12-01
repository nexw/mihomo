// Package passwire implements the observed AES-128-GCM Ninja connection stream.
// It does not interpret application authentication, addresses, or inner ciphers.
package passwire

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha3"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
)

var salt, _ = hex.DecodeString("d8b8c066c10e8b0d1b1ba3ad1f7de1525625d03f9d9f682f1bd6097b13a22b38")
var ErrNonceExhausted = errors.New("nonce exhausted")

func KDF(password string, prefix []byte) (key, verify []byte, err error) {
	if len(prefix) != 12 {
		return nil, nil, errors.New("prefix must be 12 bytes")
	}
	h := sha3.Sum512([]byte(password))
	key, err = hkdf.Key(sha3.New512, h[:16], prefix, string(salt), 16)
	if err != nil {
		return
	}
	verify, err = hkdf.Key(sha3.New512, h[:16], salt, password, 16)
	return
}

type state struct {
	a         cipher.AEAD
	shake     *sha3.SHAKE
	nonce     [12]byte
	exhausted bool
}

func newState(password string, prefix []byte) (*state, error) {
	k, _, e := KDF(password, prefix)
	if e != nil {
		return nil, e
	}
	b, e := aes.NewCipher(k)
	if e != nil {
		return nil, e
	}
	a, e := cipher.NewGCM(b)
	if e != nil {
		return nil, e
	}
	s := &state{a: a, shake: sha3.NewSHAKE128()}
	copy(s.nonce[:], prefix)
	s.shake.Write(prefix)
	s.shake.Write(k)
	return s, nil
}
func (s *state) advance() {
	for i := range s.nonce {
		s.nonce[i]++
		if s.nonce[i] != 0 {
			return
		}
	}
	s.exhausted = true
}
func (s *state) mask() ([4]byte, error) {
	var m [4]byte
	_, e := io.ReadFull(s.shake, m[:])
	return m, e
}

// Decoder owns one direction of one connection. Any non-EOF error is terminal.
type Decoder struct {
	r   io.Reader
	s   *state
	err error
}

func NewDecoder(r io.Reader, password string) (*Decoder, error) {
	var prefix [12]byte
	if _, e := io.ReadFull(r, prefix[:]); e != nil {
		return nil, e
	}
	s, e := newState(password, prefix[:])
	if e != nil {
		return nil, e
	}
	return &Decoder{r: r, s: s}, nil
}
func (d *Decoder) ReadRecord() (data, padding []byte, err error) {
	if d.err != nil {
		return nil, nil, d.err
	}
	defer func() {
		if err != nil {
			d.err = err
		}
	}()
	if d.s.exhausted {
		return nil, nil, ErrNonceExhausted
	}
	var header [20]byte
	if _, err = io.ReadFull(d.r, header[:]); err != nil {
		return
	}
	var plain []byte
	plain, err = d.s.a.Open(nil, d.s.nonce[:], header[:], nil)
	if err != nil {
		return
	}
	d.s.advance()
	if d.s.exhausted {
		return nil, nil, ErrNonceExhausted
	}
	var mask [4]byte
	mask, err = d.s.mask()
	if err != nil {
		return
	}
	n := int(binary.BigEndian.Uint16(plain[:2]) ^ binary.BigEndian.Uint16(mask[:2]))
	p := int(binary.BigEndian.Uint16(plain[2:]) ^ binary.BigEndian.Uint16(mask[2:]))
	blob := make([]byte, n+p+16)
	if _, err = io.ReadFull(d.r, blob); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return
	}
	var payload []byte
	payload, err = d.s.a.Open(nil, d.s.nonce[:], blob, nil)
	if err != nil {
		return
	}
	d.s.advance()
	return payload[:n], payload[n:], nil
}

// Encoder writes a connection prefix once and authenticated records thereafter.
// Padding bytes are supplied explicitly, allowing deterministic differential tests.
type Encoder struct {
	w   io.Writer
	s   *state
	err error
}

func NewEncoder(w io.Writer, password string) (*Encoder, error) {
	var prefix [12]byte
	if _, e := io.ReadFull(rand.Reader, prefix[:]); e != nil {
		return nil, e
	}
	return NewEncoderWithPrefix(w, password, prefix[:])
}
func NewEncoderWithPrefix(w io.Writer, password string, prefix []byte) (*Encoder, error) {
	s, e := newState(password, prefix)
	if e != nil {
		return nil, e
	}
	if e = writeAll(w, prefix); e != nil {
		return nil, e
	}
	return &Encoder{w: w, s: s}, nil
}
func (e *Encoder) WriteRecord(data, padding []byte) (err error) {
	if e.err != nil {
		return e.err
	}
	defer func() {
		if err != nil {
			e.err = err
		}
	}()
	if len(data) > 65535 || len(padding) > 65535 {
		return fmt.Errorf("record lengths exceed uint16")
	}
	if e.s.exhausted {
		return ErrNonceExhausted
	}
	mask, err := e.s.mask()
	if err != nil {
		return err
	}
	var header [4]byte
	binary.BigEndian.PutUint16(header[:2], uint16(len(data))^binary.BigEndian.Uint16(mask[:2]))
	binary.BigEndian.PutUint16(header[2:], uint16(len(padding))^binary.BigEndian.Uint16(mask[2:]))
	blob := e.s.a.Seal(nil, e.s.nonce[:], header[:], nil)
	e.s.advance()
	if e.s.exhausted {
		return ErrNonceExhausted
	}
	payload := append(append(make([]byte, 0, len(data)+len(padding)), data...), padding...)
	blob = append(blob, e.s.a.Seal(nil, e.s.nonce[:], payload, nil)...)
	e.s.advance()
	return writeAll(e.w, blob)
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
