// Package wstransport provides bounded, masked client WebSocket byte streams.
package wstransport

import (
	"bufio"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
)

type Conn struct {
	net.Conn
	r       *bufio.Reader
	pending []byte
	mu      sync.Mutex
}

func Upgrade(c net.Conn, host, path string) (*Conn, error) {
	if strings.ContainsAny(host+path, "\r\n") || !strings.HasPrefix(path, "/") {
		return nil, errors.New("invalid WS host/path")
	}
	var nonce [16]byte
	if _, e := rand.Read(nonce[:]); e != nil {
		return nil, e
	}
	key := base64.StdEncoding.EncodeToString(nonce[:])
	if _, e := fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: %s\r\n\r\n", path, host, key); e != nil {
		return nil, e
	}
	r := bufio.NewReaderSize(c, 16384)
	var header strings.Builder
	for {
		line, e := r.ReadSlice('\n')
		if e != nil {
			return nil, errors.New("WS upgrade header incomplete or too large")
		}
		if header.Len()+len(line) > 16384 {
			return nil, errors.New("WS upgrade header exceeds limit")
		}
		header.Write(line)
		if string(line) == "\r\n" {
			break
		}
	}
	resp, e := http.ReadResponse(bufio.NewReader(strings.NewReader(header.String())), nil)
	if e != nil {
		return nil, e
	}
	sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	if !hasToken(resp.Header.Get("Connection"), "upgrade") || resp.StatusCode != 101 || !strings.EqualFold(resp.Header.Get("Upgrade"), "websocket") || resp.Header.Get("Sec-WebSocket-Accept") != base64.StdEncoding.EncodeToString(sum[:]) {
		return nil, errors.New("invalid WS upgrade response")
	}
	return &Conn{Conn: c, r: r}, nil
}
func (c *Conn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for len(c.pending) == 0 {
		var h [2]byte
		if _, e := io.ReadFull(c.r, h[:]); e != nil {
			return 0, e
		}
		if h[0]&0x70 != 0 || h[1]&128 != 0 {
			return 0, errors.New("invalid server WS flags")
		}
		n := uint64(h[1] & 127)
		if n == 126 {
			var x [2]byte
			if _, e := io.ReadFull(c.r, x[:]); e != nil {
				return 0, e
			}
			n = uint64(binary.BigEndian.Uint16(x[:]))
		} else if n == 127 {
			var x [8]byte
			if _, e := io.ReadFull(c.r, x[:]); e != nil {
				return 0, e
			}
			n = binary.BigEndian.Uint64(x[:])
		}
		if n > 1<<20 {
			return 0, errors.New("WS frame exceeds limit")
		}
		op := h[0] & 15
		if op >= 8 && (n > 125 || h[0]&128 == 0) {
			return 0, errors.New("invalid WS control frame")
		}
		body := make([]byte, int(n))
		if _, e := io.ReadFull(c.r, body); e != nil {
			return 0, e
		}
		switch op {
		case 0, 2:
			c.pending = body
		case 8:
			return 0, io.EOF
		case 9:
			if e := c.frame(10, body); e != nil {
				return 0, e
			}
		case 10:
		default:
			return 0, errors.New("unsupported WS opcode")
		}
	}
	n := copy(p, c.pending)
	c.pending = c.pending[n:]
	return n, nil
}
func (c *Conn) frame(op byte, p []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	h := []byte{128 | op}
	if len(p) < 126 {
		h = append(h, 128|byte(len(p)))
	} else if len(p) <= 65535 {
		h = append(h, 128|126, byte(len(p)>>8), byte(len(p)))
	} else {
		h = append(h, 128|127)
		h = binary.BigEndian.AppendUint64(h, uint64(len(p)))
	}
	var mask [4]byte
	if _, e := rand.Read(mask[:]); e != nil {
		return e
	}
	h = append(h, mask[:]...)
	b := make([]byte, len(p))
	for i, v := range p {
		b[i] = v ^ mask[i%4]
	}
	for _, b := range [][]byte{h, b} {
		for len(b) > 0 {
			n, e := c.Conn.Write(b)
			if e != nil {
				return e
			}
			if n <= 0 {
				return io.ErrShortWrite
			}
			b = b[n:]
		}
	}
	return nil
}
func (c *Conn) Write(p []byte) (int, error) {
	total := len(p)
	for len(p) > 0 {
		n := min(len(p), 65535)
		if e := c.frame(2, p[:n]); e != nil {
			return total - len(p), e
		}
		p = p[n:]
	}
	return total, nil
}

func hasToken(value, want string) bool {
	for _, token := range strings.Split(value, ",") {
		if strings.EqualFold(strings.TrimSpace(token), want) {
			return true
		}
	}
	return false
}
