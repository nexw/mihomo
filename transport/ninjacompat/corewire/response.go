package corewire

import (
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"time"
)

// ResponseWriter owns the server-to-client state for the lifetime of one
// request. Only the first record carries the echoed request salt and time.
type ResponseWriter struct {
	w           io.Writer
	a           cipher.AEAD
	requestSalt [16]byte
	nonce       [12]byte
	first       bool
	err         error
}

func NewResponseWriter(w io.Writer, password string, requestSalt [16]byte) (*ResponseWriter, error) {
	var salt [16]byte
	if _, err := io.ReadFull(rand.Reader, salt[:]); err != nil {
		return nil, err
	}
	a, err := makeAEAD(subkey(psk(password), salt[:]))
	if err != nil {
		return nil, err
	}
	if err = writeAll(w, salt[:]); err != nil {
		return nil, err
	}
	return &ResponseWriter{w: w, a: a, requestSalt: requestSalt, first: true}, nil
}

// Write streams TCP data, splitting large writes into bounded records.
func (w *ResponseWriter) Write(p []byte) (int, error) {
	n := 0
	for len(p) > 0 {
		size := min(len(p), 60000)
		if err := w.WriteRecord(p[:size]); err != nil {
			return n, err
		}
		n += size
		p = p[size:]
	}
	return n, w.err
}

// WriteRecord preserves the record boundary required by a UDP response.
func (w *ResponseWriter) WriteRecord(data []byte) error {
	if w.err != nil {
		return w.err
	}
	if len(data) > 65535 {
		return errors.New("core response record too large")
	}
	var header [29]byte
	h := header[25:]
	if w.first {
		header[0] = 1
		binary.BigEndian.PutUint64(header[1:9], uint64(time.Now().UnixMilli()))
		copy(header[9:25], w.requestSalt[:])
		h = header[:]
	}
	binary.BigEndian.PutUint16(header[25:27], uint16(len(data)))
	frame := make([]byte, 0, len(h)+len(data)+2*w.a.Overhead())
	frame = w.a.Seal(frame, w.nonce[:], h, nil)
	advance(&w.nonce)
	frame = w.a.Seal(frame, w.nonce[:], data, nil)
	advance(&w.nonce)
	w.first = false
	w.err = writeAll(w.w, frame)
	return w.err
}

// WriteResponse writes one complete response for one-shot callers.
func WriteResponse(w io.Writer, password string, requestSalt [16]byte, data []byte) error {
	rw, err := NewResponseWriter(w, password, requestSalt)
	if err != nil {
		return err
	}
	if len(data) == 0 {
		return rw.WriteRecord(nil)
	}
	_, err = rw.Write(data)
	return err
}
