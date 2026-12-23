package systemtun

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// Conflict compares effective split routes (including DNS /32s) after Normalize.
// Sort copies by start address to avoid a quadratic scan of large route tables.
func Conflict(ip netip.Addr, p Plan, other netip.Addr, q Plan) error {
	if !other.IsValid() {
		return nil
	}
	if ip == other {
		return fmt.Errorf("duplicate virtual IP %s", ip)
	}
	if len(p.DNS) > 0 && len(q.DNS) > 0 && len(p.Domains) == 0 && len(q.Domains) == 0 {
		return errors.New("both VPNs claim default DNS; configure network.dns.domains or disable DNS on one")
	}
	names := map[string]bool{}
	for _, a := range slices.Concat(p.Domains, p.Mappings) {
		names[strings.TrimPrefix(strings.ToLower(a), ".")] = true
	}
	for _, b := range slices.Concat(q.Domains, q.Mappings) {
		if names[strings.TrimPrefix(strings.ToLower(b), ".")] {
			return fmt.Errorf("duplicate DNS domain %s", b)
		}
	}
	ordered := func(routes []netip.Prefix, self netip.Addr) []netip.Prefix {
		r := append(slices.Clone(routes), netip.PrefixFrom(self, 32))
		slices.SortFunc(r, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
		return r
	}
	a, b := ordered(p.Routes, ip), ordered(q.Routes, other)
	for len(a) > 0 && len(b) > 0 {
		if a[0].Overlaps(b[0]) {
			return fmt.Errorf("overlapping routes %s and %s; adjust network.tun_routes or use SOCKS", a[0], b[0])
		}
		if a[0].Addr().Less(b[0].Addr()) {
			a = a[1:]
		} else {
			b = b[1:]
		}
	}
	return nil
}
