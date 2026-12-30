package loopback

import (
	"errors"
	"net/netip"
	"testing"

	C "github.com/metacubex/mihomo/constant"
)

func TestLoopbackPacketChecksLocalPorts(t *testing.T) {
	d := &Detector{}
	d.packetConnMap.Store(12345, struct{}{})
	for _, ip := range []string{"127.0.0.1", "127.0.0.2", "::1"} {
		m := &C.Metadata{SrcIP: netip.MustParseAddr(ip), SrcPort: 12345}
		if err := d.CheckPacketConn(m); !errors.Is(err, ErrReject) {
			t.Fatalf("%s: expected loop rejection, got %v", ip, err)
		}
		m.SrcPort++
		if err := d.CheckPacketConn(m); err != nil {
			t.Fatalf("%s: unrelated port rejected: %v", ip, err)
		}
	}
}
