package systemtun

import (
	"net/netip"
	"reflect"
	"slices"
	"testing"
)

func TestCoexistExactAutomaticRoutes(t *testing.T) {
	addr, prefix := netip.MustParseAddr, netip.MustParsePrefix
	self, other := addr("192.0.2.1"), addr("10.0.0.19")
	guard := addr("10.0.0.99")
	keep, drop := addr("10.0.1.1"), addr("10.0.2.1")
	makePlan := func() Plan {
		p, err := Normalize(Plan{
			Routes:  []netip.Prefix{prefix("10.0.0.0/24"), prefix("10.0.1.1/32"), prefix("10.0.2.1/32")},
			Bypass:  []netip.Prefix{prefix("10.0.0.224/27")},
			Exclude: []netip.Addr{addr("10.0.0.200")},
			Guarded: []netip.Addr{guard},
			DNS:     []netip.Addr{addr("10.0.0.53")}, Domains: []string{"vpn.example"},
			Mappings: []string{"app.example"},
		})
		if err != nil {
			t.Fatal(err)
		}
		p.MarkOptional(self, map[string][]netip.Addr{"app.example": {addr("10.0.0.101")}})
		return p
	}
	p := makePlan()
	peer := func() Plan {
		return Plan{Manual: true, Routes: []netip.Prefix{
			prefix("10.0.2.0/24"), prefix("10.0.0.135/32"), prefix("10.0.0.128/26"),
		}}
	}
	q := peer()
	got, overlap := Coexist(self, p, other, q)
	want := []netip.Prefix{prefix("10.0.0.19/32"), prefix("10.0.0.128/26"), prefix("10.0.2.1/32")}
	if !slices.Equal(overlap, want) || !slices.Equal(got.PeerBypass, want) || !slices.Equal(got.Bypass, slices.Concat(p.Bypass, want)) {
		t.Fatalf("unexpected cuts %v, peer=%v, bypass=%v", overlap, got.PeerBypass, got.Bypass)
	}
	if Conflict(self, got, other, q, "") != nil || Conflict(other, q, self, got, "") != nil ||
		!slices.Contains(got.Routes, netip.PrefixFrom(guard, 32)) ||
		!slices.Contains(got.Optional, keep) || slices.Contains(got.Optional, drop) ||
		!slices.Equal(got.Domains, p.Domains) || !slices.Equal(got.DNS, p.DNS) || !slices.Equal(got.Required, p.Required) {
		t.Fatalf("bad effective plan %+v", got)
	}
	again, err := Normalize(got)
	if err != nil || !slices.Equal(again.Routes, got.Routes) {
		t.Fatal("helper normalization changed routes", err)
	}
	for subnet := range 3 {
		for host := range 256 {
			ip := netip.AddrFrom4([4]byte{10, 0, byte(subnet), byte(host)})
			if got.Contains(ip) != (p.Contains(ip) && ip != other && !q.Contains(ip)) {
				t.Fatalf("incorrect coverage for %v", ip)
			}
		}
	}
	// The caller and each subsequent peer may keep independent snapshots.
	overlap[0] = netip.Prefix{}
	if !slices.Equal(got.PeerBypass, want) || !slices.Equal(got.Bypass, slices.Concat(p.Bypass, want)) {
		t.Fatal("report aliases effective exclusions")
	}
	clear(got.Routes)
	clear(got.Bypass)
	clear(got.Optional)
	clear(got.Guarded)
	clear(got.Required)
	clear(got.Exclude)
	clear(got.Mappings)
	clear(got.Domains)
	clear(got.DNS)
	if !reflect.DeepEqual(p, makePlan()) || !reflect.DeepEqual(q, peer()) {
		t.Fatal("input snapshots were modified")
	}
}

func TestCoexistMultiplePeers(t *testing.T) {
	addr, prefix := netip.MustParseAddr, netip.MustParsePrefix
	self := addr("192.0.2.1")
	p := Plan{Routes: []netip.Prefix{prefix("10.0.0.0/24")}}
	q := Plan{Routes: []netip.Prefix{prefix("10.0.0.64/26")}}
	if unchanged, cuts := Coexist(self, p, netip.Addr{}, q); cuts != nil || !reflect.DeepEqual(unchanged, p) {
		t.Fatal("peer without an address changed the plan")
	}
	one, two := addr("10.0.0.10"), addr("10.0.0.70")
	first, cuts := Coexist(self, p, one, Plan{})
	if !slices.Equal(cuts, []netip.Prefix{prefix("10.0.0.10/32")}) {
		t.Fatal(cuts)
	}
	next, cuts := Coexist(self, first, two, q)
	if !slices.Equal(cuts, q.Routes) || !slices.Equal(next.PeerBypass, slices.Concat(first.PeerBypass, cuts)) ||
		!slices.Equal(next.Bypass, next.PeerBypass) || next.Contains(one) || next.Contains(two) || !first.Contains(two) {
		t.Fatal("lost or duplicated a peer exclusion")
	}
	if repeated, cuts := Coexist(self, next, two, q); cuts != nil || !reflect.DeepEqual(repeated, next) {
		t.Fatal("repeated negotiation changed the plan")
	}
}

func TestCoexistPreservesConflicts(t *testing.T) {
	addr, prefix := netip.MustParseAddr, netip.MustParsePrefix
	self, peer := addr("192.0.2.1"), addr("192.0.2.2")
	overlap := addr("10.0.0.5")
	for _, tc := range []struct {
		name  string
		setup func(*Plan, *Plan, *netip.Addr)
	}{
		{"manual", func(p, q *Plan, other *netip.Addr) { p.Manual = true }},
		{"same virtual IP", func(p, q *Plan, other *netip.Addr) { *other = self }},
		{"peer covers self", func(p, q *Plan, other *netip.Addr) { q.Routes = append(q.Routes, prefix("192.0.2.0/24")) }},
		{"guard", func(p, q *Plan, other *netip.Addr) { p.Guarded = []netip.Addr{overlap} }},
		{"DNS", func(p, q *Plan, other *netip.Addr) { p.DNS = []netip.Addr{overlap} }},
		{"static", func(p, q *Plan, other *netip.Addr) { p.Required = []netip.Addr{overlap} }},
		{"default DNS", func(p, q *Plan, other *netip.Addr) {
			p.DNS, q.DNS = []netip.Addr{addr("10.0.0.99")}, []netip.Addr{overlap}
		}},
		{"duplicate domains", func(p, q *Plan, other *netip.Addr) {
			p.Mappings, q.Mappings = []string{"example.test"}, []string{".Example.test"}
		}},
		{"empty", func(p, q *Plan, other *netip.Addr) { q.Routes = slices.Clone(p.Routes) }},
		{"missing DNS route", func(p, q *Plan, other *netip.Addr) { p.DNS = []netip.Addr{addr("10.9.0.1")} }},
		{"unapplied bypass", func(p, q *Plan, other *netip.Addr) { p.Bypass = []netip.Prefix{prefix("10.0.0.96/28")} }},
		{"unapplied peer exclusion", func(p, q *Plan, other *netip.Addr) { q.Exclude = []netip.Addr{overlap} }},
		{"bad route", func(p, q *Plan, other *netip.Addr) { p.Routes = append(p.Routes, netip.Prefix{}) }},
		{"bad peer route", func(p, q *Plan, other *netip.Addr) { q.Routes = append(q.Routes, prefix("::/0")) }},
		{"too many cuts", func(p, q *Plan, other *netip.Addr) {
			for i := range maxSkippedHosts {
				ip := netip.AddrFrom4([4]byte{10, 0, 0, byte(i + 64)})
				q.Routes = append(q.Routes, netip.PrefixFrom(ip, 32))
			}
		}},
		{"too many splits", func(p, q *Plan, other *netip.Addr) {
			p.Routes = []netip.Prefix{prefix("10.0.0.0/8")}
			for i := range 10 {
				ip := netip.AddrFrom4([4]byte{10, byte(i + 1), 0, 1})
				q.Routes = append(q.Routes, netip.PrefixFrom(ip, 32))
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			other := peer
			p := Plan{Routes: []netip.Prefix{prefix("10.0.0.0/24")}}
			q := Plan{Routes: []netip.Prefix{prefix("10.0.0.0/26")}}
			tc.setup(&p, &q, &other)
			p.Report = func(RouteEvent) { t.Fatal("speculative failure reported") }
			got, cuts := Coexist(self, p, other, q)
			if got.Report == nil {
				t.Fatal("report callback lost")
			}
			got.Report, p.Report = nil, nil
			if cuts != nil || !reflect.DeepEqual(got, p) || Conflict(self, got, other, q, "") == nil {
				t.Fatal("unsafe overlap was accepted", cuts)
			}
		})
	}
}
