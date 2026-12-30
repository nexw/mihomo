package corewire

import (
	"bytes"
	"crypto/aes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"github.com/metacubex/blake3"
	"io"
	"net"
	"time"
)

// RequestWriter owns one client-to-server core stream. It buffers initialization
// until the first payload, so prefix, identity and first packet share a write.
type RequestWriter struct {
	Command          byte
	w                io.Writer
	user, node, host string
	port             uint16
	aeadState        *Request
	Salt             [16]byte
	initialized      bool
	err              error
}

func NewRequestWriter(w io.Writer, user, node, host string, port uint16) (*RequestWriter, error) {
	if user == "" || node == "" || host == "" || port == 0 {
		return nil, errors.New("missing core identity/destination")
	}
	e := &RequestWriter{w: w, user: user, node: node, host: host, port: port}
	if _, err := io.ReadFull(rand.Reader, e.Salt[:]); err != nil {
		return nil, err
	}
	a, err := makeAEAD(subkey(psk(user), e.Salt[:]))
	if err != nil {
		return nil, err
	}
	e.aeadState = &Request{a: a}
	return e, nil
}
func address(host string, port uint16) ([]byte, error) {
	var b []byte
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			b = append([]byte{1}, v4...)
		} else {
			b = append([]byte{4}, ip.To16()...)
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return nil, errors.New("invalid destination domain")
		}
		b = append([]byte{3, byte(len(host))}, []byte(host)...)
	}
	return binary.BigEndian.AppendUint16(b, port), nil
}
func (e *RequestWriter) seal(header, body []byte) ([]byte, error) {
	s := e.aeadState
	buf := s.a.Seal(nil, s.n[:], header, nil)
	advance(&s.n)
	buf = append(buf, s.a.Seal(nil, s.n[:], body, nil)...)
	advance(&s.n)
	return buf, nil
}

// NeedHandshake lets the tunnel flush a TCP destination even if the remote
// application speaks first. For UDP an empty write would be a real packet.
func (e *RequestWriter) NeedHandshake() bool {
	return e.Command != 2 && !e.initialized && e.err == nil
}

func (e *RequestWriter) Write(data []byte) (written int, err error) {
	if e.err != nil {
		return 0, e.err
	}
	defer func() {
		if err != nil {
			e.err = err
		}
	}()
	if e.Command == 2 && len(data) > 60000 {
		return 0, errors.New("UDP datagram exceeds prototype limit")
	}
	zeroPacket := e.Command == 2 && len(data) == 0
	first := !e.initialized
	for len(data) > 0 || first || zeroPacket {
		zeroPacket = false
		n := len(data)
		if n > 60000 {
			n = 60000
		}
		var header, body, wire []byte
		if first {
			addr, er := address(e.host, e.port)
			if er != nil {
				return written, er
			}
			// Match core.planFirstBlock: pad in [1, 877-addressLen], then
			// limit the first data fragment so its padded body is at most 880B.
			bound := 877 - len(addr)
			if e.Command == 2 {
				bound -= len(data)
			}
			if bound < 1 {
				bound = 1
			}
			var random [4]byte
			if _, er = io.ReadFull(rand.Reader, random[:]); er != nil {
				return written, er
			}
			padLen := 1 + int(binary.LittleEndian.Uint32(random[:])%uint32(bound))
			capacity := 877 - len(addr) - (padLen - 1)
			if capacity < 1 {
				capacity = 1
			}
			if e.Command != 2 && n > capacity {
				n = capacity
			}
			padding := make([]byte, padLen)
			if _, er = io.ReadFull(rand.Reader, padding); er != nil {
				return written, er
			}
			body = binary.BigEndian.AppendUint16(addr, uint16(padLen))
			body = append(body, padding...)
			body = append(body, data[:n]...)
			header = make([]byte, 12)
			header[1] = 1
			if e.Command == 2 {
				header[1] = 2
			}
			binary.BigEndian.PutUint64(header[2:10], uint64(time.Now().UnixMilli()))
			binary.BigEndian.PutUint16(header[10:], uint16(len(body)))
			key := make([]byte, 16)
			blake3.DeriveKey(key, "e14d197ae519bdd2d9a75ae94df7e208", append(psk(e.node), e.Salt[:]...))
			block, er := aes.NewCipher(key)
			if er != nil {
				return written, er
			}
			sum := blake3.Sum512(psk(e.user))
			id := make([]byte, 16)
			block.Encrypt(id, sum[:16])
			wire = append(append([]byte(nil), e.Salt[:]...), id...)
		} else {
			header = make([]byte, 4)
			binary.BigEndian.PutUint16(header[:2], uint16(n))
			body = data[:n]
		}
		encoded, er := e.seal(header, body)
		if er != nil {
			return written, er
		}
		wire = append(wire, encoded...)
		if er = writeAll(e.w, wire); er != nil {
			return written, er
		}
		written += n
		data = data[n:]
		e.initialized = true
		first = false
	}
	return written, nil
}

// ResponseReader checks authenticated metadata, including the echoed request
// salt, before releasing any server data. Only the observed TCP format applies.
type ResponseReader struct {
	r               io.Reader
	password        string
	requestSalt     [16]byte
	state           *Request
	first           bool
	buf             []byte
	err             error
	MetadataChecked bool
}

func NewResponseReader(r io.Reader, password string, salt [16]byte) *ResponseReader {
	return &ResponseReader{r: r, password: password, requestSalt: salt, first: true}
}
func (d *ResponseReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if d.err != nil {
		return 0, d.err
	}
	for len(d.buf) == 0 {
		if err := d.next(); err != nil {
			d.err = err
			return 0, err
		}
	}
	n := copy(p, d.buf)
	d.buf = d.buf[n:]
	return n, nil
}
func (d *ResponseReader) next() error {
	if d.state == nil {
		var salt [16]byte
		if _, e := io.ReadFull(d.r, salt[:]); e != nil {
			return e
		}
		a, e := makeAEAD(subkey(psk(d.password), salt[:]))
		if e != nil {
			return e
		}
		d.state = &Request{r: d.r, a: a}
	}
	hs, pos := 4, 0
	if d.first {
		hs, pos = 29, 25
	}
	header, err := d.state.open(hs)
	if err != nil {
		return err
	}
	if d.first {
		if header[0] != 1 {
			return errors.New("invalid core response type")
		}
		if subtle.ConstantTimeCompare(header[9:25], d.requestSalt[:]) != 1 {
			return errors.New("core response request salt mismatch")
		}
		stamp := int64(binary.BigEndian.Uint64(header[1:9]))
		delta := time.Now().UnixMilli() - stamp
		if delta < -30000 || delta > 30000 {
			return errors.New("core response timestamp outside 30s window")
		}
		d.MetadataChecked = true
	}
	n := int(binary.BigEndian.Uint16(header[pos : pos+2]))
	pad := int(binary.BigEndian.Uint16(header[pos+2 : pos+4]))
	if pad > n {
		return errors.New("invalid core response padding")
	}
	body, err := d.state.open(n)
	if err != nil {
		return err
	}
	d.buf = bytes.Clone(body[:n-pad])
	d.first = false
	return nil
}

// ReadRecord preserves one authenticated response block for UDP datagrams.
func (d *ResponseReader) ReadRecord() ([]byte, error) {
	if d.err != nil {
		return nil, d.err
	}
	if len(d.buf) > 0 {
		return nil, errors.New("cannot mix buffered stream and packet reads")
	}
	if err := d.next(); err != nil {
		d.err = err
		return nil, err
	}
	b := d.buf
	d.buf = nil
	return b, nil
}
