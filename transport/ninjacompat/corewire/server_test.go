package corewire

import (
	"bytes"
	"errors"
	"io"
	"testing"
	"time"
)

func TestStreamingResponseWrites(t *testing.T) {
	var raw, want bytes.Buffer
	salt := [16]byte{42}
	writer, err := NewResponseWriter(&raw, "sample", salt)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{0, 1, 641, 130000, 64, 8} {
		p := bytes.Repeat([]byte{byte(n)}, n)
		want.Write(p)
		if m, err := writer.Write(p); err != nil || m != n {
			t.Fatal(m, err)
		}
	}
	reader := NewResponseReader(&raw, "sample", salt)
	got := make([]byte, want.Len())
	if _, err := io.ReadFull(reader, got); err != nil || !bytes.Equal(got, want.Bytes()) || !reader.MetadataChecked || raw.Len() != 0 {
		t.Fatal("stream mismatch", err)
	}
}

func TestRequestPacketsAndTimestamp(t *testing.T) {
	var raw bytes.Buffer
	writer, err := NewRequestWriter(&raw, "sample", "node", "::1", 3222)
	if err != nil {
		t.Fatal(err)
	}
	writer.Command = 2
	packets := [][]byte{nil, []byte("a"), nil, bytes.Repeat([]byte{1}, 60000), []byte("last")}
	before := time.Now().UnixMilli()
	for _, p := range packets {
		if _, err := writer.Write(p); err != nil {
			t.Fatal(err)
		}
	}
	r, err := NewRequest(&raw, "sample", "node")
	if err != nil {
		t.Fatal(err)
	}
	if r.Timestamp < before || r.Timestamp > time.Now().UnixMilli() || r.Host != "::1" {
		t.Fatal("bad metadata")
	}
	for i, p := range packets {
		got, err := r.ReadPacket()
		if err != nil || !bytes.Equal(got, p) {
			t.Fatalf("packet %d: %d bytes, %v", i, len(got), err)
		}
	}
	if _, err := r.ReadPacket(); err == nil {
		t.Fatal("missing end of stream")
	}
}

func TestResponseDatagramBoundaries(t *testing.T) {
	var raw bytes.Buffer
	w, err := NewResponseWriter(&raw, "sample", [16]byte{})
	if err != nil {
		t.Fatal(err)
	}
	if w.WriteRecord(make([]byte, 65536)) == nil {
		t.Fatal("oversized record accepted")
	}
	r := NewResponseReader(&raw, "sample", [16]byte{})
	for _, size := range []int{0, 60019, 65535, 1} {
		data := bytes.Repeat([]byte{123}, size)
		if err := w.WriteRecord(data); err != nil {
			t.Fatal(err)
		}
		got, err := r.ReadRecord()
		if err != nil || !bytes.Equal(got, data) {
			t.Fatal(size, len(got), err)
		}
	}
}

type failingWriter struct{ bytes.Buffer }

func (w *failingWriter) Write(b []byte) (int, error) {
	if w.Len() > 0 {
		return 0, io.ErrClosedPipe
	}
	return w.Buffer.Write(b)
}

func TestResponseWriteErrorIsTerminal(t *testing.T) {
	w, err := NewResponseWriter(&failingWriter{}, "sample", [16]byte{})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if _, err := w.Write([]byte("data")); !errors.Is(err, io.ErrClosedPipe) {
			t.Fatal(err)
		}
	}
}
