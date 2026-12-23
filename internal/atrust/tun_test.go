package atrust

import (
	"net"
	"net/netip"
	"testing"

	refclient "uneasyconnect/internal/atrustref/client"
	"uneasyconnect/internal/systemtun"
)

func TestTUNDomainPool(t *testing.T) {
	prefix := netip.MustParsePrefix
	p := systemtun.Plan{}
	pool := domainPool(p, nil, nil, 0, 1, false)
	if pool != prefix("198.18.0.0/24") {
		t.Fatal(pool)
	}
	p.Routes = []netip.Prefix{pool}
	real := []refclient.IPResource{{IPMin: net.ParseIP("198.18.0.8"), IPMax: net.ParseIP("198.18.0.8")}}
	p.Bypass = []netip.Prefix{prefix("198.18.1.0/25")}
	avoid := []netip.Addr{netip.MustParseAddr("198.18.2.8")}
	if got := domainPool(p, real, avoid, 0, 1, false); got != prefix("198.18.3.0/24") {
		t.Fatal(got)
	}
	p.Manual = true
	p.Routes = []netip.Prefix{prefix("10.0.0.0/8")}
	if got := domainPool(p, real, nil, 17, 1, true); got.IsValid() {
		t.Fatal("manual plan expanded", got)
	}
	p.Routes = []netip.Prefix{prefix("198.19.10.0/24")}
	if got := domainPool(p, real, nil, 17, 1, true); got != p.Routes[0] {
		t.Fatal(got)
	}
	p.Manual = false
	p.Routes = []netip.Prefix{prefix("0.0.0.0/0")}
	if got := domainPool(p, real, avoid, 0, 255, true); got.Bits() != 20 || got.Contains(avoid[0]) {
		t.Fatal(got)
	}
	p.Bypass = []netip.Prefix{prefix("198.18.0.0/15")}
	if got := domainPool(p, real, nil, 0, 1, false); got.IsValid() {
		t.Fatal(got)
	}
}

func TestTUNDomainPoolAfterEndpointRemoval(t *testing.T) {
	// The gateway IP set has already had the tunnel node removed. A global
	// grant now looks like many non-default routes, including 198.18.0.0/15.
	p, err := systemtun.Normalize(systemtun.Plan{
		Routes:  []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
		Exclude: []netip.Addr{netip.MustParseAddr("203.0.113.8")},
	})
	if err != nil {
		t.Fatal(err)
	}
	grants := []refclient.IPResource{{IPMin: net.IPv4zero, IPMax: net.IPv4bcast}}
	if got := domainPool(p, grants, p.Exclude, 0, 1, true); !got.IsValid() {
		t.Fatal("global grant suppressed virtual domain routes")
	}
	grants = append(grants, refclient.IPResource{IPMin: net.ParseIP("198.18.0.8"), IPMax: net.ParseIP("198.18.0.8")})
	for _, manual := range []bool{false, true} {
		p.Manual = manual
		if got := domainPool(p, grants, p.Exclude, 0, 1, true); !got.IsValid() || got.Contains(netip.MustParseAddr("198.18.0.8")) {
			t.Fatal("mixed grants", got)
		}
	}
}
