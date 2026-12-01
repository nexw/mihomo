package corewire

import (
	"bytes"
	"encoding/binary"
	"io"
	"testing"
)

func TestOwnRequestWriterWithServerParser(t *testing.T) {
	var wire bytes.Buffer
	w, err := NewRequestWriter(&wire, "public-user", "public-node", "127.0.0.1", 18080)
	if err != nil {
		t.Fatal(err)
	}
	want := bytes.Repeat([]byte("request-body"), 7000)
	if n, err := w.Write(want); err != nil || n != len(want) {
		t.Fatal(n, err)
	}
	r, err := NewRequest(bytes.NewReader(wire.Bytes()), "public-user", "public-node")
	if err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(want))
	if _, err = io.ReadFull(r, got); err != nil || !bytes.Equal(got, want) {
		t.Fatal("request data mismatch", err)
	}
}
func TestOwnResponseReaderChecksMetadata(t *testing.T) {
	salt := [16]byte{1, 2, 3}
	var wire bytes.Buffer
	want := bytes.Repeat([]byte("response"), 10000)
	if err := WriteResponse(&wire, "public-user", salt, want); err != nil {
		t.Fatal(err)
	}
	r := NewResponseReader(bytes.NewReader(wire.Bytes()), "public-user", salt)
	got := make([]byte, len(want))
	if _, err := io.ReadFull(r, got); err != nil || !bytes.Equal(want, got) || !r.MetadataChecked {
		t.Fatal("response mismatch or unchecked metadata", err)
	}
	for _, bad := range []struct {
		pw   string
		salt [16]byte
	}{{"wrong", salt}, {"public-user", [16]byte{7}}} {
		r := NewResponseReader(bytes.NewReader(wire.Bytes()), bad.pw, bad.salt)
		if _, err := r.Read(make([]byte, 1)); err == nil {
			t.Fatal("accepted wrong response identity")
		}
	}
}
func TestOwnRequestInvalidDestination(t *testing.T) {
	for _, host := range []string{"", string(bytes.Repeat([]byte{'x'}, 256))} {
		var b bytes.Buffer
		w, err := NewRequestWriter(&b, "public-user", "public-node", host, 80)
		if err == nil {
			_, err = w.Write([]byte("x"))
		}
		if err == nil {
			t.Fatal("accepted invalid destination")
		}
	}
}

func TestUDPFirstDatagramPreserved(t *testing.T) {
	for _, size := range []int{0, 29, 1200, 60000} {
		var wire bytes.Buffer
		w, err := NewRequestWriter(&wire, "public-user", "public-node", "127.0.0.1", 18081)
		if err != nil {
			t.Fatal(err)
		}
		w.Command = 2
		want := bytes.Repeat([]byte{23}, size)
		n, err := w.Write(want)
		if err != nil || n != size {
			t.Fatal(n, err)
		}
		r, err := NewRequest(bytes.NewReader(wire.Bytes()), "public-user", "public-node")
		if err != nil || r.Command != 2 || !bytes.Equal(r.b, want) {
			t.Fatalf("UDP first datagram size %d not preserved: %v", size, err)
		}
	}
	var wire bytes.Buffer
	w, _ := NewRequestWriter(&wire, "u", "n", "127.0.0.1", 53)
	w.Command = 2
	if _, err := w.Write(make([]byte, 60001)); err == nil {
		t.Fatal("accepted datagram requiring split")
	}
}

func TestResponseTypeAndTimestampRejected(t *testing.T) {
	salt := [16]byte{9}
	for _, mode := range []string{"type", "stale"} {
		var wire bytes.Buffer
		if err := WriteResponse(&wire, "public-user", salt, []byte("x")); err != nil {
			t.Fatal(err)
		}
		b := bytes.Clone(wire.Bytes())
		a, _ := makeAEAD(subkey(psk("public-user"), b[:16]))
		nonce := make([]byte, 12)
		h, err := a.Open(nil, nonce, b[16:61], nil)
		if err != nil {
			t.Fatal(err)
		}
		if mode == "type" {
			h[0] = 0
		} else {
			for i := 1; i < 9; i++ {
				h[i] = 0
			}
		}
		copy(b[16:61], a.Seal(nil, nonce, h, nil))
		r := NewResponseReader(bytes.NewReader(b), "public-user", salt)
		if _, err := r.Read(make([]byte, 1)); err == nil || r.MetadataChecked {
			t.Fatal("accepted invalid response metadata", mode)
		}
	}
}

func TestTCPFirstPacketPlanBound(t *testing.T) {
	for i := 0; i < 10; i++ {
		var wire bytes.Buffer
		w, err := NewRequestWriter(&wire, "public-user", "public-node", "dns.google", 443)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = w.Write(make([]byte, 7000)); err != nil {
			t.Fatal(err)
		}
		b := wire.Bytes()
		a, _ := makeAEAD(subkey(psk("public-user"), b[:16]))
		h, err := a.Open(nil, make([]byte, 12), b[32:60], nil)
		if err != nil {
			t.Fatal(err)
		}
		if n := int(binary.BigEndian.Uint16(h[10:])); n > 880 {
			t.Fatal("TCP first body exceeds reference plan", n)
		}
	}
}
