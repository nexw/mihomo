package wstransport

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gobwas/ws"
	"github.com/gobwas/ws/wsutil"
)

func TestServerUpgradeAndBinaryStream(t *testing.T) {
	d := bytes.Repeat([]byte{42}, 150000)
	done := make(chan error, 1)
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := Accept(w, r)
		if err != nil {
			done <- err
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		input := make([]byte, len(d))
		if _, err := io.ReadFull(conn, input); err != nil {
			done <- err
			return
		}
		_, err = conn.Write(input)
		done <- err
	}))
	defer s.Close()
	raw, err := net.DialTimeout("tcp", s.Listener.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	raw.SetDeadline(time.Now().Add(5 * time.Second))
	client, err := Upgrade(raw, "localhost", "/sample")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = client.Write(d); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, len(d))
	if _, err = io.ReadFull(client, reply); err != nil || !bytes.Equal(d, reply) {
		t.Fatal("roundtrip", err)
	}
	if err = <-done; err != nil {
		t.Fatal(err)
	}
}

func TestServerRejectsInvalidFrames(t *testing.T) {
	for _, input := range [][]byte{
		{0x82, 0},
		{0x81, 0x80, 1, 2, 3, 4},
		{0x80, 0x80, 1, 2, 3, 4},
		{0x82, 0xff, 0, 0, 0, 0, 0, 0x10, 0, 1, 1, 2, 3, 4},
	} {
		c := newServerConn(nil, bytes.NewReader(input))
		if _, err := c.Read(make([]byte, 1)); err == nil || err == io.EOF || err == io.ErrUnexpectedEOF {
			t.Fatalf("invalid frame %x was not rejected: %v", input, err)
		}
	}
}

func TestServerFragmentedMessageAndPing(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	a.SetDeadline(time.Now().Add(5 * time.Second))
	b.SetDeadline(time.Now().Add(5 * time.Second))
	var frames bytes.Buffer
	for _, f := range []ws.Frame{
		ws.NewFrame(ws.OpBinary, false, []byte("one")),
		ws.NewPingFrame([]byte("ok")),
		ws.NewFrame(ws.OpContinuation, true, []byte("two")),
	} {
		if err := ws.WriteFrame(&frames, ws.MaskFrame(f)); err != nil {
			t.Fatal(err)
		}
	}
	c := newServerConn(a, &frames)
	done := make(chan error, 1)
	go func() {
		var pong bytes.Buffer
		_ = wsutil.WriteServerMessage(&pong, ws.OpPong, []byte("ok"))
		got := make([]byte, pong.Len())
		_, err := io.ReadFull(b, got)
		if err == nil && !bytes.Equal(got, pong.Bytes()) {
			err = io.ErrUnexpectedEOF
		}
		done <- err
	}()
	data := make([]byte, 6)
	if _, err := io.ReadFull(c, data); err != nil || string(data) != "onetwo" {
		t.Fatal(string(data), err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
