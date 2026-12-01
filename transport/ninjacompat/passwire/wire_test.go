package passwire

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

type shortReader struct{ r io.Reader }

func (r shortReader) Read(b []byte) (int, error) {
	if len(b) > 1 {
		b = b[:1]
	}
	return r.r.Read(b)
}

type shortWriter struct{ b bytes.Buffer }

func (w *shortWriter) Write(b []byte) (int, error) {
	if len(b) > 3 {
		b = b[:3]
	}
	return w.b.Write(b)
}
func TestStreamingFragmentationAndCarry(t *testing.T) {
	w := &shortWriter{}
	prefix := make([]byte, 12)
	prefix[0] = 255
	e, err := NewEncoderWithPrefix(w, "public-test", prefix)
	if err != nil {
		t.Fatal(err)
	}
	cases := [][]byte{nil, []byte("first"), bytes.Repeat([]byte{17}, 65535), []byte("last")}
	for i, b := range cases {
		if err = e.WriteRecord(b, bytes.Repeat([]byte{9}, i)); err != nil {
			t.Fatal(err)
		}
	}
	d, err := NewDecoder(shortReader{bytes.NewReader(w.b.Bytes())}, "public-test")
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range cases {
		got, pad, err := d.ReadRecord()
		if err != nil || !bytes.Equal(got, want) || len(pad) != i {
			t.Fatalf("record %d: data %d padding %d error %v", i, len(got), len(pad), err)
		}
	}
	if _, _, err = d.ReadRecord(); err != io.EOF {
		t.Fatal(err)
	}
}
func TestTamperTruncationAndWrongPassword(t *testing.T) {
	var b bytes.Buffer
	e, _ := NewEncoderWithPrefix(&b, "public-test", make([]byte, 12))
	e.WriteRecord([]byte("body"), []byte("pad"))
	wire := b.Bytes()
	for _, index := range []int{12, 32, len(wire) - 1} {
		x := bytes.Clone(wire)
		x[index] ^= 1
		d, _ := NewDecoder(bytes.NewReader(x), "public-test")
		if _, _, err := d.ReadRecord(); err == nil {
			t.Fatal("accepted corrupt", index)
		}
	}
	for _, n := range []int{12, 13, 31, 32, len(wire) - 1} {
		d, err := NewDecoder(bytes.NewReader(wire[:n]), "public-test")
		if err == nil {
			_, _, err = d.ReadRecord()
		}
		if err == nil || err == io.EOF && n != 12 {
			t.Fatal("accepted truncation", n, err)
		}
	}
	d, _ := NewDecoder(bytes.NewReader(wire), "wrong")
	_, _, err := d.ReadRecord()
	if err == nil {
		t.Fatal("accepted wrong password")
	}
	_, _, again := d.ReadRecord()
	if !errors.Is(again, err) {
		t.Fatal("decoder error not sticky")
	}
}
func TestBoundsAndExhaustion(t *testing.T) {
	var b bytes.Buffer
	if _, err := NewEncoderWithPrefix(&b, "test", nil); err == nil {
		t.Fatal("accepted bad prefix")
	}
	e, _ := NewEncoderWithPrefix(&b, "test", bytes.Repeat([]byte{255}, 12))
	if err := e.WriteRecord(nil, nil); !errors.Is(err, ErrNonceExhausted) {
		t.Fatal(err)
	}
	b.Reset()
	e, _ = NewEncoderWithPrefix(&b, "test", make([]byte, 12))
	if err := e.WriteRecord(make([]byte, 65536), nil); err == nil {
		t.Fatal("accepted oversized record")
	}
}
