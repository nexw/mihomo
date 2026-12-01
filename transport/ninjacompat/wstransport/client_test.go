package wstransport

import (
	"bufio"
	"bytes"
	"crypto/sha1"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

func TestUpgradeMaskAndStream(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	client.SetDeadline(time.Now().Add(3 * time.Second))
	server.SetDeadline(time.Now().Add(3 * time.Second))
	done := make(chan error, 1)
	go func() {
		r := bufio.NewReader(server)
		req, e := http.ReadRequest(r)
		if e != nil {
			done <- e
			return
		}
		sum := sha1.Sum([]byte(req.Header.Get("Sec-WebSocket-Key") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		fmt.Fprintf(server, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", base64.StdEncoding.EncodeToString(sum[:]))
		var h [2]byte
		if _, e = io.ReadFull(r, h[:]); e != nil {
			done <- e
			return
		}
		if h[0] != 0x82 || h[1] != 0x83 {
			done <- fmt.Errorf("unmasked client write")
			return
		}
		var mask [4]byte
		io.ReadFull(r, mask[:])
		b := make([]byte, 3)
		io.ReadFull(r, b)
		for i := range b {
			b[i] ^= mask[i%4]
		}
		if !bytes.Equal(b, []byte("abc")) {
			done <- fmt.Errorf("wrong masked payload")
			return
		}
		server.Write([]byte{0x82, 2, 'h', 'e'})
		server.Write([]byte{0x82, 3, 'l', 'l', 'o'})
		done <- nil
	}()
	c, e := Upgrade(client, "localhost", "/test")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = c.Write([]byte("abc")); e != nil {
		t.Fatal(e)
	}
	b := make([]byte, 5)
	if _, e = io.ReadFull(c, b); e != nil || string(b) != "hello" {
		t.Fatal(string(b), e)
	}
	if e = <-done; e != nil {
		t.Fatal(e)
	}
}
func TestServerMaskedFrameRejected(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	a.SetDeadline(time.Now().Add(time.Second))
	go func() { b.Write([]byte{0x82, 0x80}) }()
	c := &Conn{Conn: a, r: bufio.NewReader(a)}
	if _, e := c.Read(make([]byte, 1)); e == nil {
		t.Fatal("accepted masked server frame")
	}
}
func TestHeaderInjectionRejected(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if _, e := Upgrade(a, "host\r\nInjected: x", "/test"); e == nil {
		t.Fatal("accepted header injection")
	}
}
