// Package ninjaclient assembles the observed AES-128-GCM TLS/WS/pass/core client.
package ninjaclient

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"github.com/metacubex/mihomo/transport/ninjacompat/corewire"
	"github.com/metacubex/mihomo/transport/ninjacompat/passwire"
	"github.com/metacubex/mihomo/transport/ninjacompat/wstransport"
	"io"
	"net"
	"strconv"
	"sync"
	"time"
)

type Config struct {
	DialContext      func(context.Context, string, string) (net.Conn, error) `json:"-"`
	PacketMode       bool
	Server           string
	Port             uint16
	ServerName       string
	SkipCertVerify   bool
	WSHost           string
	WSPath           string
	UserPassword     string
	NodePassword     string
	PassPassword     string
	PaddingMin       int
	PaddingRandomMax int
}
type streamReader struct {
	r        io.Reader
	password string
	d        *passwire.Decoder
	b        []byte
}

func (r *streamReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if r.d == nil {
		d, e := passwire.NewDecoder(r.r, r.password)
		if e != nil {
			return 0, e
		}
		r.d = d
	}
	for len(r.b) == 0 {
		b, _, e := r.d.ReadRecord()
		if e != nil {
			return 0, e
		}
		r.b = b
	}
	n := copy(p, r.b)
	r.b = r.b[n:]
	return n, nil
}

type streamWriter struct {
	e        *passwire.Encoder
	verify   []byte
	first    bool
	min, max int
}

func (w *streamWriter) Write(p []byte) (int, error) {
	total := len(p)
	for len(p) > 0 {
		n := min(len(p), 65000)
		b := p[:n]
		if w.first {
			b = append(append(append([]byte(nil), w.verify...), 1), b...)
		}
		pad := max(0, w.min-len(b))
		if w.max > 0 {
			var x [4]byte
			if _, e := rand.Read(x[:]); e != nil {
				return total - len(p), e
			}
			v := uint32(x[0]) | uint32(x[1])<<8 | uint32(x[2])<<16 | uint32(x[3])<<24
			pad += int(v % uint32(w.max+1))
		}
		padding := make([]byte, pad)
		if _, e := rand.Read(padding); e != nil {
			return total - len(p), e
		}
		if e := w.e.WriteRecord(b, padding); e != nil {
			return total - len(p), e
		}
		w.first = false
		p = p[n:]
	}
	return total, nil
}

type Conn struct {
	net.Conn
	writer *corewire.RequestWriter
	reader *corewire.ResponseReader
	mu     sync.Mutex
	readMu sync.Mutex
}

func (c *Conn) NeedHandshake() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.writer.NeedHandshake()
}
func (c *Conn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.writer.Write(p)
}
func (c *Conn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	return c.reader.Read(p)
}
func (c *Conn) MetadataChecked() bool {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	return c.reader.MetadataChecked
}
func Dial(ctx context.Context, cfg Config, host string, port uint16) (conn *Conn, err error) {
	if cfg.PaddingMin < 0 || cfg.PaddingMin > 4096 || cfg.PaddingRandomMax < 0 || cfg.PaddingRandomMax > 4096 {
		return nil, errors.New("padding configuration outside prototype bounds")
	}
	dial := cfg.DialContext
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	raw, e := dial(ctx, "tcp", net.JoinHostPort(cfg.Server, strconv.Itoa(int(cfg.Port))))
	if e != nil {
		return nil, e
	}
	defer func() {
		if err != nil {
			raw.Close()
		}
	}()
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(20 * time.Second)
	}
	raw.SetDeadline(deadline)
	t := tls.Client(raw, &tls.Config{ServerName: cfg.ServerName, InsecureSkipVerify: cfg.SkipCertVerify, NextProtos: []string{"http/1.1"}, MinVersion: tls.VersionTLS12})
	if e = t.HandshakeContext(ctx); e != nil {
		return nil, e
	}
	ws, e := wstransport.Upgrade(t, cfg.WSHost, cfg.WSPath)
	if e != nil {
		return nil, e
	}
	outer, e := passwire.NewEncoder(&prefixWriter{w: ws}, cfg.PassPassword)
	if e != nil {
		return nil, e
	}
	_, verify, e := passwire.KDF(cfg.PassPassword, make([]byte, 12))
	if e != nil {
		return nil, e
	}
	ow := &streamWriter{e: outer, verify: verify, first: true, min: cfg.PaddingMin, max: cfg.PaddingRandomMax}
	writer, e := corewire.NewRequestWriter(ow, cfg.UserPassword, cfg.NodePassword, host, port)
	if e != nil {
		return nil, e
	}
	if cfg.PacketMode {
		writer.Command = 2
	}
	reader := corewire.NewResponseReader(&streamReader{r: ws, password: cfg.PassPassword}, cfg.UserPassword, writer.Salt)
	if e = raw.SetDeadline(time.Time{}); e != nil {
		return nil, e
	}
	return &Conn{Conn: ws, writer: writer, reader: reader}, nil
}

// ReadPacket preserves the core response block and strips its source address.
func (c *Conn) ReadPacket() ([]byte, string, uint16, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	b, e := c.reader.ReadRecord()
	if e != nil {
		return nil, "", 0, e
	}
	if len(b) < 1 {
		return nil, "", 0, io.ErrUnexpectedEOF
	}
	p := 1
	host := ""
	switch b[0] {
	case 1:
		if len(b) < 7 {
			return nil, "", 0, io.ErrUnexpectedEOF
		}
		host = net.IP(b[1:5]).String()
		p = 5
	case 4:
		if len(b) < 19 {
			return nil, "", 0, io.ErrUnexpectedEOF
		}
		host = net.IP(b[1:17]).String()
		p = 17
	case 3:
		if len(b) < 2 {
			return nil, "", 0, io.ErrUnexpectedEOF
		}
		n := int(b[1])
		if len(b) < n+4 {
			return nil, "", 0, io.ErrUnexpectedEOF
		}
		host = string(b[2 : 2+n])
		p = 2 + n
	default:
		return nil, "", 0, errors.New("invalid packet source address")
	}
	port := uint16(b[p])<<8 | uint16(b[p+1])
	return b[p+2:], host, port, nil
}

// Coalesce the connection prefix with the first encrypted pass record, matching
// the reference client's first WebSocket message instead of flushing prefix12.
type prefixWriter struct {
	w           io.Writer
	prefix      []byte
	initialized bool
}

func (w *prefixWriter) Write(p []byte) (int, error) {
	if !w.initialized {
		if len(p) != 12 {
			return 0, errors.New("invalid initial pass prefix")
		}
		w.prefix = append([]byte(nil), p...)
		w.initialized = true
		return len(p), nil
	}
	if w.prefix != nil {
		n, e := w.w.Write(append(w.prefix, p...))
		prefix := len(w.prefix)
		w.prefix = nil
		if n < prefix {
			return 0, e
		}
		return n - prefix, e
	}
	return w.w.Write(p)
}

// DialPacket selects the observed fixed-destination core UDP association.
func DialPacket(ctx context.Context, cfg Config, host string, port uint16) (*Conn, error) {
	cfg.PacketMode = true
	return Dial(ctx, cfg, host, port)
}
func (c *Conn) WritePacket(data []byte) (int, error) {
	if c.writer.Command != 2 {
		return 0, errors.New("not a UDP association")
	}
	return c.Write(data)
}
