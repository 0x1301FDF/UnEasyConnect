package atrust

import (
	"context"
	"encoding/binary"
	"errors"
	"hash/fnv"
	"net"
	"net/netip"
	"strings"
	"sync"

	"uneasyconnect/internal/atrustref/client"
	"uneasyconnect/internal/atrustref/resolve"
)

// Each virtual destination identifies one hostname and, if client-side
// resolution is required, one real IPv4. Never infer a name from a shared IP.
type TUNOptions struct {
	Pool    netip.Prefix
	Names   []string
	Hosts   map[string][]netip.Addr
	Resolve func(context.Context, string) (netip.Addr, error)
	AllowIP func(netip.Addr) bool
}

type tunTarget struct {
	name string
	real netip.Addr
}

type tunDomains struct {
	TUNOptions
	rules    client.DomainResources
	mu       sync.RWMutex
	byIP     map[netip.Addr]tunTarget
	byName   map[tunTarget]netip.Addr
	rotation map[string]int
}

func newTUNDomains(o TUNOptions, rules client.DomainResources) *tunDomains {
	return &tunDomains{TUNOptions: o, rules: rules, byIP: make(map[netip.Addr]tunTarget), byName: make(map[tunTarget]netip.Addr), rotation: make(map[string]int)}
}

func (b *TUNConn) MappingNames() []string { return b.domains.Names }

// Match an exact name first, then its longest matching wildcard suffix.
// A wildcard never grants its own apex.
func (d *tunDomains) match(name, proto string, port int) (client.DomainResource, bool) {
	for name != "" {
		if proto == "tcp" {
			if rule, ok := client.MatchDomainResourceWhere(d.rules[name], proto, port, func(r client.DomainResource) bool { return r.AppID != "" && !r.EnableTCPPrefL3 }); ok {
				return rule, true
			}
		}
		if rule, ok := client.MatchDomainResource(d.rules[name], proto, port); ok && rule.AppID != "" {
			return rule, true
		}
		i := strings.IndexByte(name[1:], '.')
		if i < 0 {
			break
		}
		name = name[i+1:]
	}
	return client.DomainResource{}, false
}

func (d *tunDomains) target(ip netip.Addr) (tunTarget, bool) {
	if !d.Pool.Contains(ip) {
		return tunTarget{}, false
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.byIP[ip], true
}

// Lookup is called only by the session's local mapping DNS listener. Virtual
// addresses are never reused in a session, even when upstream DNS rotates.
func (b *TUNConn) Lookup(ctx context.Context, host string) (netip.Addr, error) {
	d := b.domains
	if b.ctx.Err() != nil {
		return netip.Addr{}, net.ErrClosed
	}
	if !d.Pool.Addr().Is4() || d.Pool.Bits() < 15 || d.Pool.Bits() > 30 || host == "" {
		return netip.Addr{}, client.ErrResourceNotFound
	}
	var needReal, gateway bool
	for name := host; ; {
		for _, r := range d.rules[name] {
			if r.AppID == "" {
				continue
			}
			if (r.Protocol == "tcp" || r.Protocol == "all") && !r.EnableTCPPrefL3 && r.AddrPretend {
				gateway = true
			}
			if r.Protocol != "tcp" || r.EnableTCPPrefL3 || !r.AddrPretend {
				needReal = true
			}
		}
		i := strings.IndexByte(name[1:], '.')
		if i < 0 {
			break
		}
		name = name[i+1:]
	}
	if !needReal && !gateway {
		return netip.Addr{}, client.ErrResourceNotFound
	}
	target := tunTarget{name: host}
	if ips, mapped := d.Hosts[host]; mapped {
		if len(ips) == 0 {
			return netip.Addr{}, client.ErrResourceNotFound
		}
		d.mu.Lock()
		target.real = ips[d.rotation[host]%len(ips)]
		d.rotation[host] = (d.rotation[host] + 1) % len(ips)
		d.mu.Unlock()
	} else if needReal && d.Resolve != nil {
		var err error
		resolveCtx, cancel := context.WithCancel(ctx)
		stop := context.AfterFunc(b.ctx, cancel)
		target.real, err = d.Resolve(resolveCtx, host)
		stop()
		cancel()
		if err != nil && !gateway {
			return netip.Addr{}, err
		}
	}
	if b.ctx.Err() != nil {
		return netip.Addr{}, net.ErrClosed
	}
	if target.real.IsValid() && d.AllowIP != nil && !d.AllowIP(target.real) {
		return netip.Addr{}, client.ErrResourceNotFound
	}
	if !target.real.Is4() && !gateway {
		return netip.Addr{}, errors.New("aTrust domain requires a VPN IPv4 mapping")
	}
	if err := ctx.Err(); err != nil {
		return netip.Addr{}, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if ip, ok := d.byName[target]; ok {
		return ip, nil
	}
	// Start each search at a stable slot, so the order of the first DNS
	// queries after reconnect doesn't normally change cached addresses.
	size := uint32(1)<<(32-d.Pool.Bits()) - 2
	if uint32(len(d.byIP)) >= size {
		return netip.Addr{}, errors.New("aTrust domain address pool exhausted")
	}
	hash := fnv.New32a()
	hash.Write([]byte(target.name))
	hash.Write(target.real.AsSlice())
	raw := d.Pool.Masked().Addr().As4()
	base := binary.BigEndian.Uint32(raw[:])
	for slot := hash.Sum32() % size; ; slot = (slot + 1) % size {
		binary.BigEndian.PutUint32(raw[:], base+1+slot)
		ip := netip.AddrFrom4(raw)
		if _, used := d.byIP[ip]; !used {
			d.byName[target] = ip
			d.byIP[ip] = target
			return ip, nil
		}
	}
}

func (b *TUNConn) shortTarget(ip netip.Addr, port int) (context.Context, *net.TCPAddr, bool) {
	addr := &net.TCPAddr{IP: net.IP(ip.AsSlice()), Port: port}
	a, alias := b.domains.target(ip)
	if !alias {
		rule, ok := matchTCPIPResource(b.client.resourceIndex, addr, false)
		return b.ctx, addr, ok && rule.AppID != ""
	}
	if a.name == "" {
		return nil, nil, false
	}
	rule, ok := b.domains.match(a.name, "tcp", port)
	if !ok || rule.EnableTCPPrefL3 {
		return nil, nil, false
	}
	// An explicit mapping takes priority over gateway-side resolution.
	if len(b.domains.Hosts[a.name]) != 0 {
		rule.AddrPretend = false
	}
	if !rule.AddrPretend && !a.real.Is4() {
		return nil, nil, false
	}
	addr.IP = net.IPv4zero
	if !rule.AddrPretend {
		addr.IP = net.IP(a.real.AsSlice())
	}
	ctx := context.WithValue(b.ctx, resolve.ContextKeyDomainResource, rule)
	ctx = context.WithValue(ctx, resolve.ContextKeyResolveHost, a.name)
	return ctx, addr, true
}
