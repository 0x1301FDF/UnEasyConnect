package systemtun

import (
	"net/netip"
	"testing"
)

func TestConflict(t *testing.T) {
	ip := netip.MustParseAddr
	a, b := ip("192.168.1.1"), ip("192.168.1.2")
	base := Plan{DNS: []netip.Addr{ip("10.0.0.1")}, Routes: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/16")}, Mappings: []string{"app.internal"}}
	for _, tc := range []struct {
		name string
		addr netip.Addr
		p    Plan
		want bool
	}{
		{"same IP", a, Plan{}, true},
		{"nested", b, Plan{Routes: []netip.Prefix{netip.MustParsePrefix("10.0.1.0/24")}}, true},
		{"route to peer IP", ip("10.0.0.9"), Plan{}, true},
		{"default DNS", b, Plan{DNS: []netip.Addr{ip("10.3.0.1")}}, true},
		{"mapping", b, Plan{Domains: []string{"App.internal"}}, true},
		{"mapping suffix", b, Plan{Mappings: []string{".app.internal"}}, true},
		{"split DNS", b, Plan{DNS: []netip.Addr{ip("10.3.0.1")}, Domains: []string{"other.internal"}}, false},
		{"disjoint", b, Plan{Routes: []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16")}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if (Conflict(a, base, tc.addr, tc.p) != nil) != tc.want || (Conflict(tc.addr, tc.p, a, base) != nil) != tc.want {
				t.Fatal("incorrect conflict result")
			}
		})
	}
}
