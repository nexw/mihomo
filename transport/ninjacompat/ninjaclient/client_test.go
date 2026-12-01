package ninjaclient

import (
	"bytes"
	"testing"
)

func TestPrefixCoalesced(t *testing.T) {
	var wire bytes.Buffer
	w := &prefixWriter{w: &wire}
	prefix := bytes.Repeat([]byte{7}, 12)
	if n, e := w.Write(prefix); e != nil || n != 12 || wire.Len() != 0 {
		t.Fatal("prefix flushed before first record")
	}
	if n, e := w.Write([]byte("record")); e != nil || n != 6 {
		t.Fatal(n, e)
	}
	if !bytes.Equal(wire.Bytes(), append(prefix, []byte("record")...)) {
		t.Fatal("prefix lost")
	}
	w.Write([]byte("next"))
	if wire.Len() != 12+6+4 {
		t.Fatal("prefix repeated")
	}
}
