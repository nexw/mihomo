// Package ninjaserver accepts authenticated Ninja sessions on an upgraded
// WebSocket byte stream. Routing and socket ownership stay with the listener.
package ninjaserver

import (
	"crypto/subtle"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/metacubex/mihomo/transport/ninjacompat/corewire"
	"github.com/metacubex/mihomo/transport/ninjacompat/passwire"
)

const (
	clockWindow       = 30 * time.Second
	maxRecentRequests = 65536
	MaxDatagram       = 60000
)

// Server shares a bounded replay window across all sessions of one listener.
type Server struct {
	user, node, pass string
	verify           []byte
	udp              bool
	mu               sync.Mutex
	seen             map[[16]byte]int64
	nextSweep        int64
}

func New(user, node, pass string, udp bool) (*Server, error) {
	if strings.TrimSpace(user) == "" || strings.TrimSpace(node) == "" || strings.TrimSpace(pass) == "" {
		return nil, errors.New("ninja: password, node-password and pass-password are required")
	}
	_, verify, err := passwire.KDF(pass, make([]byte, 12))
	if err != nil {
		return nil, err
	}
	return &Server{user: user, node: node, pass: pass, verify: verify, udp: udp, seen: make(map[[16]byte]int64)}, nil
}

func (s *Server) admit(salt [16]byte, stamp, now int64) bool {
	window := clockWindow.Milliseconds()
	if stamp < now-window || stamp > now+window {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if now >= s.nextSweep {
		for k, expires := range s.seen {
			if expires < now {
				delete(s.seen, k)
			}
		}
		s.nextSweep = now + 1000
	}
	if _, dup := s.seen[salt]; dup || len(s.seen) >= maxRecentRequests {
		return false
	}
	// Keep it until the authenticated timestamp can no longer pass the skew check.
	s.seen[salt] = stamp + window
	return true
}

// Accept consumes the complete authenticated request before exposing a target.
// The caller applies a handshake deadline and owns the underlying socket.
func (s *Server) Accept(ws net.Conn) (*Conn, error) {
	decoder, err := passwire.NewDecoder(ws, s.pass)
	if err != nil {
		return nil, err
	}
	first, _, err := decoder.ReadRecord()
	if err != nil {
		return nil, err
	}
	if len(first) < 17 || first[16] != 1 || subtle.ConstantTimeCompare(s.verify, first[:16]) != 1 {
		return nil, errors.New("ninja: invalid pass identity or mode")
	}
	req, err := corewire.NewRequest(&passReader{dec: decoder, buf: first[17:]}, s.user, s.node)
	if err != nil {
		return nil, err
	}
	if req.Port == 0 || !validHost(req.Host) {
		return nil, errors.New("ninja: invalid destination")
	}
	if req.Command == 2 {
		if !s.udp {
			return nil, errors.New("ninja: UDP disabled")
		}
		if _, err = netip.ParseAddr(req.Host); err != nil {
			return nil, errors.New("ninja: UDP requires a fixed IP destination")
		}
	}
	if !s.admit(req.Salt, req.Timestamp, time.Now().UnixMilli()) {
		return nil, errors.New("ninja: request outside replay window or duplicate")
	}
	enc, err := passwire.NewEncoder(ws, s.pass)
	if err != nil {
		return nil, err
	}
	resp, err := corewire.NewResponseWriter(passWriter{enc}, s.user, req.Salt)
	if err != nil {
		return nil, err
	}
	return &Conn{Conn: ws, request: req, response: resp}, nil
}

func validHost(host string) bool {
	if host == "" || len(host) > 253 || strings.ContainsAny(host, "[]/%\\") {
		return false
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return !ip.IsUnspecified() && !ip.IsMulticast()
	}
	if strings.Contains(host, ":") || strings.Trim(host, ".") == "" {
		return false
	}
	return strings.IndexFunc(host, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) }) == -1
}

// Conn provides the initial payload followed by subsequent authenticated
// records. Packet sessions use ReadPacket and WritePacket exclusively.
type Conn struct {
	net.Conn
	request         *corewire.Request
	response        *corewire.ResponseWriter
	readMu, writeMu sync.Mutex
}

func (c *Conn) Destination() (string, uint16) { return c.request.Host, c.request.Port }
func (c *Conn) IsUDP() bool                   { return c.request.Command == 2 }
func (c *Conn) Read(p []byte) (int, error) {
	if c.IsUDP() {
		return 0, errors.New("ninja: expected packet read")
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()
	return c.request.Read(p)
}
func (c *Conn) Write(p []byte) (int, error) {
	if c.IsUDP() {
		return 0, errors.New("ninja: expected packet write")
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return c.response.Write(p)
}
func (c *Conn) ReadPacket() ([]byte, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	data, err := c.request.ReadPacket()
	if len(data) > MaxDatagram {
		return nil, errors.New("ninja: datagram too large")
	}
	return data, err
}

// WritePacket writes a SOCKS-encoded source address and payload as a single record.
func (c *Conn) WritePacket(src, data []byte) error {
	if !c.IsUDP() || len(src) == 0 || len(data) > MaxDatagram {
		return errors.New("ninja: invalid packet response")
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if err := c.SetWriteDeadline(time.Now().Add(15 * time.Second)); err != nil {
		return err
	}
	defer c.SetWriteDeadline(time.Time{})
	p := make([]byte, len(src)+len(data))
	copy(p, src)
	copy(p[len(src):], data)
	return c.response.WriteRecord(p)
}

type passReader struct {
	dec *passwire.Decoder
	buf []byte
}

func (r *passReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for len(r.buf) == 0 {
		record, _, err := r.dec.ReadRecord()
		if err != nil {
			return 0, err
		}
		r.buf = record
	}
	n := copy(p, r.buf)
	r.buf = r.buf[n:]
	return n, nil
}

type passWriter struct{ enc *passwire.Encoder }

func (w passWriter) Write(p []byte) (int, error) {
	total := len(p)
	for len(p) > 0 {
		n := min(len(p), 65535)
		if err := w.enc.WriteRecord(p[:n], nil); err != nil {
			return total - len(p), err
		}
		p = p[n:]
	}
	return total, nil
}

var _ net.Conn = (*Conn)(nil)
