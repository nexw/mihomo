package wstransport

import (
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/gobwas/ws"
	"github.com/gobwas/ws/wsutil"
)

// Accept upgrades one HTTP/1.1 request. The hijacked reader may already
// contain part of the first message, so keep it for the entire connection.
func Accept(w http.ResponseWriter, r *http.Request) (net.Conn, error) {
	key, err := base64.StdEncoding.DecodeString(r.Header.Get("Sec-WebSocket-Key"))
	if err != nil || len(key) != 16 || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		http.Error(w, "invalid websocket request", http.StatusBadRequest)
		return nil, errors.New("invalid websocket request")
	}
	u := ws.HTTPUpgrader{Timeout: 10 * time.Second}
	raw, rw, _, err := u.Upgrade(r, w)
	if err != nil {
		if raw != nil {
			_ = raw.Close()
		}
		return nil, err
	}
	return newServerConn(raw, rw.Reader), nil
}

type serverConn struct {
	net.Conn
	reader  *wsutil.Reader
	writeMu sync.Mutex
}

func newServerConn(raw net.Conn, r io.Reader) *serverConn {
	c := &serverConn{Conn: raw, reader: wsutil.NewServerSideReader(r)}
	c.reader.MaxFrameSize = 1 << 20
	c.reader.OnIntermediate = c.control
	return c
}

func (c *serverConn) control(h ws.Header, r io.Reader) error {
	// Serialize pong and close frames with regular binary writes.
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	handler := wsutil.ControlHandler{Src: r, Dst: c.Conn, State: ws.StateServerSide, DisableSrcCiphering: true}
	return handler.Handle(h)
}

func (c *serverConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		n, err := c.reader.Read(p)
		// The end of a WebSocket message is not the end of the byte stream.
		if err == io.EOF {
			err = nil
		}
		if err == wsutil.ErrNoFrameAdvance {
			h, err := c.reader.NextFrame()
			if err != nil {
				return 0, err
			}
			switch {
			case h.OpCode.IsControl():
				if err := c.control(h, c.reader); err != nil {
					return 0, err
				}
			case h.OpCode != ws.OpBinary:
				return 0, errors.New("expected a binary websocket message")
			}
			continue
		}
		if n != 0 || err != nil {
			return n, err
		}
	}
}

func (c *serverConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if err := wsutil.WriteServerBinary(c.Conn, p); err != nil {
		return 0, err
	}
	return len(p), nil
}
