package ninjaserver

import (
	"math"
	"sync"
	"sync/atomic"
	"testing"
)

func TestAdmissionWindow(t *testing.T) {
	const now int64 = 1800000000000
	window := clockWindow.Milliseconds()
	s, err := New("test-user", "test-node", "test-pass", false)
	if err != nil {
		t.Fatal(err)
	}
	for _, stamp := range []int64{now - window - 1, now + window + 1, math.MaxInt64, math.MinInt64} {
		if s.admit([16]byte{}, stamp, now) {
			t.Fatalf("admitted timestamp %d", stamp)
		}
	}
	if !s.admit([16]byte{1}, now-window, now) || !s.admit([16]byte{2}, now+window, now) {
		t.Fatal("window endpoints must be accepted")
	}
	if s.admit([16]byte{2}, now+window, now+2*window) {
		t.Fatal("a future-dated request was replayed at the last valid instant")
	}
	if !s.admit([16]byte{2}, now+2*window+1000, now+2*window+1000) {
		t.Fatal("expired entry not released")
	}
}

func TestConcurrentReplay(t *testing.T) {
	s, err := New("test-user", "test-node", "test-pass", true)
	if err != nil {
		t.Fatal(err)
	}
	var accepted atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if s.admit([16]byte{42}, 100000, 100000) {
				accepted.Add(1)
			}
		}()
	}
	wg.Wait()
	if accepted.Load() != 1 {
		t.Fatalf("accepted %d copies", accepted.Load())
	}
}

func TestDestination(t *testing.T) {
	for _, host := range []string{"", "bad domain", "x/y", "x\\y", "bad\x00host", "a:1234", "0.0.0.0", "::", "[::1]", "fe80::1%lo", "224.0.0.1"} {
		if validHost(host) {
			t.Fatalf("accepted invalid destination %q", host)
		}
	}
	for _, host := range []string{"example.test", "localhost", "127.0.0.1", "::1", "2001:db8::1"} {
		if !validHost(host) {
			t.Fatalf("rejected destination %q", host)
		}
	}
}
