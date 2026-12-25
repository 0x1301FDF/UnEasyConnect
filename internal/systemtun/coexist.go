package systemtun

import (
	"cmp"
	"net/netip"
	"slices"
)

// Coexist yields only the overlapping part of a new automatic plan to an
// existing session. As in Conflict, both route tables must be effective plans
// after Normalize. On any ambiguity return the original plan for Conflict.
func Coexist(ip netip.Addr, p Plan, other netip.Addr, q Plan) (Plan, []netip.Prefix) {
	if p.Manual || !ip.Is4() || !other.Is4() || IsReserved(ip) || IsReserved(other) ||
		ip == other || q.Contains(ip) || len(p.Routes) == 0 || len(p.Routes) > maxRoutes || len(q.Routes) > maxRoutes {
		return p, nil
	}
	a := peerRouteSet(slices.Clone(p.Routes))
	b := peerRouteSet(append(slices.Clone(q.Routes), netip.PrefixFrom(other, 32)))
	var overlap []netip.Prefix
	for len(a) != 0 && len(b) != 0 {
		x, y := a[0], b[0]
		switch {
		case !x.Overlaps(y):
			if x.Addr().Less(y.Addr()) {
				a = a[1:]
			} else {
				b = b[1:]
			}
		case x.Bits() >= y.Bits():
			overlap = append(overlap, x)
			a = a[1:]
		default:
			overlap = append(overlap, y)
			b = b[1:]
		}
		if len(p.PeerBypass)+len(overlap) > maxSkippedHosts {
			return p, nil
		}
	}
	if len(overlap) == 0 || !effectivePeerRoutes(p) || !effectivePeerRoutes(q) {
		return p, nil
	}
	next := p
	next.Report = nil // speculative checks must not emit setup failures
	next.Routes = slices.Clone(p.Routes)
	next.Domains = slices.Clone(p.Domains)
	next.Mappings = slices.Clone(p.Mappings)
	next.Guarded = slices.Clone(p.Guarded)
	next.Required = slices.Clone(p.Required)
	next.Exclude = slices.Clone(p.Exclude)
	next.Bypass = slices.Concat(p.Bypass, overlap)
	next.PeerBypass = slices.Concat(p.PeerBypass, overlap)
	// Normalize uses subtractPrefix for every bypass and re-pins guarded /32s.
	next, err := Normalize(next)
	if err != nil || len(next.Routes) > len(p.Routes)+maxRouteSplits ||
		!slices.Equal(next.DNS, p.DNS) || !slices.Equal(next.Domains, p.Domains) ||
		Conflict(ip, next, other, q, "") != nil {
		return p, nil
	}
	for _, target := range next.Required {
		if !next.Contains(target) {
			return p, nil
		}
	}
	next.Optional = nil
	for _, target := range p.Optional {
		if next.Contains(target) {
			next.Optional = append(next.Optional, target)
		}
	}
	next.Report = p.Report
	return next, overlap
}

// Re-normalizing an unfinished plan could add DNS destinations or cut
// unrelated addresses in addition to the intersections reported to the user.
func effectivePeerRoutes(p Plan) bool {
	for _, ip := range p.DNS {
		if !p.Contains(ip) {
			return false
		}
	}
	for _, ip := range p.Exclude {
		if !ip.IsValid() || p.Contains(ip.Unmap()) {
			return false
		}
	}
	for _, b := range p.Bypass {
		if !b.IsValid() || !b.Addr().Is4() || slices.ContainsFunc(p.Routes, b.Overlaps) {
			return false
		}
	}
	return true
}

// Return disjoint prefixes in address order, dropping duplicates and nested
// host pins so each intersection is counted once. Operates on a private copy.
func peerRouteSet(routes []netip.Prefix) []netip.Prefix {
	slices.SortFunc(routes, func(a, b netip.Prefix) int {
		return cmp.Or(a.Addr().Compare(b.Addr()), a.Bits()-b.Bits())
	})
	set := routes[:0]
	for _, r := range routes {
		if !r.IsValid() || !r.Addr().Is4() || r.Masked() != r || slices.ContainsFunc(reservedPrefixes, r.Overlaps) {
			return nil
		}
		if len(set) == 0 || !set[len(set)-1].Contains(r.Addr()) {
			set = append(set, r)
		}
	}
	return set
}
