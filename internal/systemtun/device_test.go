package systemtun

import (
	"net/netip"
	"testing"
)

func TestOutboundPolicy(t *testing.T) {
	ip := netip.MustParseAddr("192.0.2.10")
	routes := []netip.Prefix{netip.MustParsePrefix("198.51.100.20/32")}
	for _, tc := range []struct {
		src, dst string
		protocol byte
		allowed  bool
	}{{"192.0.2.10", "198.51.100.20", 6, true}, {"192.0.2.10", "198.51.100.20", 17, true}, {"192.0.2.10", "192.0.2.10", 17, false}, {"192.0.2.11", "198.51.100.20", 6, false}, {"192.0.2.10", "203.0.113.8", 17, false}, {"192.0.2.10", "224.0.0.251", 17, false}} {
		p := make([]byte, 20)
		p[0] = 0x45
		p[3] = 20
		p[9] = tc.protocol
		copy(p[12:16], netip.MustParseAddr(tc.src).AsSlice())
		copy(p[16:20], netip.MustParseAddr(tc.dst).AsSlice())
		if got := allowOutbound(p, ip, routes); got != tc.allowed {
			t.Fatalf("%+v got %v", tc, got)
		}
	}
}
