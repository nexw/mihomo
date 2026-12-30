//go:build with_large_udp && !with_low_memory

package pool

const (
	RelayBufferSize = 32 * 1024

	// A 60,000-byte Ninja datagram plus its SOCKS address must fit in one
	// read on the mixed listener and on the receiving end of a direct route.
	UDPBufferSize = 64 * 1024
)
