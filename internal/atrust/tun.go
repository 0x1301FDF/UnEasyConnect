package atrust

import (
	"context"
	"encoding/binary"
	"errors"
	"hash/fnv"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"inet.af/netaddr"
	refclient "uneasyconnect/internal/atrustref/client"
	ref "uneasyconnect/internal/atrustref/client/atrust"
	"uneasyconnect/internal/easyconnect"
	"uneasyconnect/internal/mappingdns"
	"uneasyconnect/internal/systemtun"
)

// PlanTUN reserves a small, session-local slice of the benchmarking range
// before Normalize, including for a gateway that only publishes names.
func (c *Client) PlanTUN(p *systemtun.Plan, dnsEnabled bool) error {
	c.tunOptions = ref.TUNOptions{}
	if !dnsEnabled {
		return nil
	}
	if c.core == nil {
		return errors.New("aTrust tunnel not initialized")
	}
	rules, err := c.core.DomainResources()
	if err != nil {
		return err
	}
	wildcard := false
	for key, grants := range rules {
		name := strings.TrimPrefix(key, ".")
		if normalized, e := easyconnect.NormalizeHost(name); e != nil || normalized != name || len(grants) == 0 {
			continue
		}
		if strings.HasPrefix(key, ".") {
			wildcard = true
		}
		c.tunOptions.Names = append(c.tunOptions.Names, key)
	}
	if len(c.tunOptions.Names) == 0 {
		return nil
	}
	slices.Sort(c.tunOptions.Names)
	self, err := c.core.IP()
	if err != nil {
		return err
	}
	hash := fnv.New32a()
	hash.Write([]byte(c.host))
	hash.Write(self)
	avoid := slices.Concat(p.Exclude, p.DNS)
	if addr, ok := netip.AddrFromSlice(self); ok {
		avoid = append(avoid, addr.Unmap())
	}
	for _, ep := range c.core.NodeTargets() {
		if ap, e := netip.ParseAddrPort(ep); e == nil {
			avoid = append(avoid, ap.Addr().Unmap())
		}
	}
	resources, err := c.core.IPResources()
	if err != nil {
		return err
	}
	pool := domainPool(*p, resources, avoid, hash.Sum32(), len(c.tunOptions.Names), wildcard)
	if !pool.IsValid() {
		c.tunOptions = ref.TUNOptions{}
		// A manual plan never implicitly expands to capture domain traffic.
		if p.Manual || len(p.Routes) > 0 {
			return nil
		}
		return errors.New("aTrust has no available TUN domain address range")
	}
	c.tunOptions.Pool = pool
	if !p.Manual {
		p.Routes = append(p.Routes, pool)
	}
	return nil
}

func domainPool(p systemtun.Plan, resources []refclient.IPResource, avoid []netip.Addr, seed uint32, count int, wildcard bool) netip.Prefix {
	// The routing set is merged and has node addresses subtracted, so a
	// default grant can look like many specific routes. Check the original
	// grants for real services that must not be shadowed in any routing mode.
	area := netaddr.MustParseIPPrefix("198.18.0.0/15").Range()
	base := area.From().As4()
	global := netaddr.MustParseIPPrefix("0.0.0.0/0").Range()
	var occupied []netaddr.IPRange
	for _, r := range resources {
		start, ok1 := netaddr.FromStdIP(r.IPMin)
		end, ok2 := netaddr.FromStdIP(r.IPMax)
		if !ok1 || !ok2 {
			continue
		}
		span := netaddr.IPRangeFrom(start, end)
		if span != global && span.Overlaps(area) {
			occupied = append(occupied, span)
		}
	}
	bits := 24
	if wildcard {
		bits = 20
	}
	for bits > 15 && (1<<(32-bits))-2 < count {
		bits--
	}
	for ; bits <= 24; bits++ {
		if (1<<(32-bits))-2 < count {
			break
		}
		n := uint32(1) << (bits - 15)
		for i := uint32(0); i < n; i++ {
			var raw [4]byte
			binary.BigEndian.PutUint32(raw[:], binary.BigEndian.Uint32(base[:])+(((seed+i)%n)<<(32-bits)))
			pool := netip.PrefixFrom(netip.AddrFrom4(raw), bits)
			if slices.ContainsFunc(avoid, pool.Contains) || slices.ContainsFunc(p.Bypass, pool.Overlaps) {
				continue
			}
			candidate := netaddr.IPPrefixFrom(netaddr.IPFrom4(raw), uint8(bits)).Range()
			if slices.ContainsFunc(occupied, candidate.Overlaps) {
				continue
			}
			if p.Manual && !slices.ContainsFunc(p.Routes, func(r netip.Prefix) bool { return r.Bits() <= bits && r.Contains(pool.Addr()) }) {
				continue
			}
			return pool
		}
	}
	return netip.Prefix{}
}

func (c *Client) EnableTUN(ctx context.Context, t *easyconnect.Tunnel, p systemtun.Plan, hosts map[string][]netip.Addr) error {
	o := c.tunOptions
	if o.Pool.IsValid() {
		// Recheck the final exclusions, including actual endpoints discovered
		// by dialers after the initial resource plan.
		if !slices.ContainsFunc(p.Routes, func(r netip.Prefix) bool { return r.Bits() <= o.Pool.Bits() && r.Contains(o.Pool.Addr()) }) {
			return errors.New("aTrust domain address pool conflicts with a VPN endpoint")
		}
		mappings, _ := c.core.DNSResource()
		o.Hosts = make(map[string][]netip.Addr, len(mappings))
		// Retain a tombstone for a gateway mapping removed by route filtering.
		// A matching wildcard must not turn it back into a gateway lookup.
		for name := range mappings {
			if normalized, err := easyconnect.NormalizeHost(name); err == nil {
				o.Hosts[normalized] = nil
			}
		}
		maps.Copy(o.Hosts, hosts)
		for host, ips := range hosts {
			if slices.ContainsFunc(ips, o.Pool.Contains) {
				return errors.New("aTrust host mapping conflicts with the virtual domain address pool")
			}
			if _, found := slices.BinarySearch(c.tunOptions.Names, host); found {
				continue
			}
			for i, candidate := range host {
				if candidate != '.' {
					continue
				}
				if _, found := slices.BinarySearch(c.tunOptions.Names, host[i:]); found {
					o.Names = append(o.Names, host)
					break
				}
			}
		}
		pool := o.Pool
		o.AllowIP = func(ip netip.Addr) bool {
			return easyconnect.ValidHostIP(ip) && !systemtun.IsReserved(ip) && ip != t.IP && !pool.Contains(ip) &&
				!slices.Contains(p.Exclude, ip) && !slices.ContainsFunc(p.Bypass, func(r netip.Prefix) bool { return r.Contains(ip) }) &&
				(!p.Manual || p.Contains(ip))
		}
		o.Resolve = func(ctx context.Context, name string) (netip.Addr, error) {
			return mappingdns.LookupIPv4(ctx, p.DNS, name)
		}
	}
	conn, err := c.core.NewTUNConn(ctx, t.PacketConn, o)
	if err != nil {
		return err
	}
	t.PacketConn = conn
	return nil
}
