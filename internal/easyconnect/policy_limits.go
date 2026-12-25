package easyconnect

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"

	diag "uneasyconnect/internal/diagnostic"
)

// Restricted reports that some destinations have an additional per-IP veto.
func (p *ResourcePolicy) Restricted() bool { return len(p.limits) != 0 }

func (p *ResourcePolicy) RestrictedAddresses() []netip.Addr {
	var addrs []netip.Addr
	for ip := range p.limits {
		addrs = append(addrs, ip)
	}
	slices.SortFunc(addrs, netip.Addr.Compare)
	return addrs
}

func (p *ResourcePolicy) RestrictedDNS(servers []netip.Addr) bool {
	for _, ip := range servers {
		if _, ok := p.limits[ip.Unmap()]; ok {
			return true
		}
	}
	return false
}

// A URL describes an application launch target. Only the authority may
// supply its address. The independent port at the same index still applies.
func resourceAuthority(raw, service string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.ContainsAny(raw, "\x00\r\n\t\\") {
		return "", false
	}
	_, rest, absolute := strings.Cut(raw, "://")
	if !absolute {
		host, path, hasPath := strings.Cut(raw, "/")
		// Do not treat a malformed prefix length as an application path.
		if hasPath && path != "" && strings.Trim(path, "0123456789") == "" && !strings.Contains(host, ":") {
			return "", false
		}
		return host, !strings.ContainsAny(host, "@%?# []")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" || u.User != nil || u.Hostname() == "" {
		return "", false
	}
	switch u.Scheme {
	case "http", "https":
		if service == "ftp" {
			return "", false
		}
	case "ftp":
		if service == "http" || service == "https" {
			return "", false
		}
	default:
		return "", false
	}
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		rest = rest[:i]
	}
	return u.Host, rest == u.Host && !strings.ContainsAny(rest, "@% []")
}

// After a path, a bare field may be a parameter rather than a new
// destination. Keep same-authority repetitions and explicit URLs. In a
// query/fragment even a URL can be a parameter, so require the same host.
type resourceTail struct {
	authority string
	query     bool
}

func (t *resourceTail) ambiguous(raw string) bool {
	_, rest, urlForm := strings.Cut(raw, "://")
	if !urlForm {
		rest = raw
	}
	i := strings.IndexAny(rest, "/?#")
	if i >= 0 && !urlForm {
		if _, err := netip.ParsePrefix(raw); err == nil {
			i = -1
		}
	}
	authority := rest
	if i >= 0 {
		authority = rest[:i]
	}
	if t.authority != "" && !strings.EqualFold(t.authority, authority) {
		if !urlForm {
			return true
		}
		if t.query {
			prev, _, _ := strings.Cut(t.authority, ":")
			host, _, _ := strings.Cut(authority, ":")
			if !strings.EqualFold(prev, host) {
				return true
			}
		}
	}
	*t = resourceTail{}
	if i >= 0 {
		t.authority = authority
		t.query = strings.ContainsAny(rest[i:], "?#")
	}
	return false
}

// A conflicting record can be isolated only if every item unambiguously
// identifies the same IPv4 TCP destination. Take the upper bound from the
// already compiled, matching pairs, never from a union of advertised ranges.
// An empty set keeps the route but rejects every packet to that destination.
func (p *ResourcePolicy) limitRecord(r policyRecord, hosts, ports []string, matches []ResourceRule) bool {
	if len(hosts) < 2 || len(hosts) != len(ports) || r.Proto != "0" || !validResourceID(r.ID) {
		return false
	}
	service := strings.ToLower(r.Service)
	switch service {
	case "http", "https", "ftp", "other":
	default:
		return false
	}
	var ip netip.Addr
	for i, raw := range hosts {
		if strings.Contains(raw, "://") != strings.Contains(hosts[0], "://") {
			return false
		}
		authority, ok := resourceAuthority(raw, service)
		if !ok {
			return false
		}
		target, err := netip.ParseAddrPort(authority)
		if err != nil || !ValidHostIP(target.Addr()) || target.Port() == 0 || target.String() != authority {
			return false
		}
		if i > 0 && target.Addr() != ip {
			return false
		}
		lo, _, _ := strings.Cut(ports[i], "~")
		if minPort, err := strconv.ParseUint(lo, 10, 16); err != nil || minPort == 0 {
			return false
		}
		ip = target.Addr()
	}
	if _, dup := p.limits[ip]; dup {
		return false
	}
	allowed := make(map[uint16]bool)
	for _, rule := range matches {
		if rule.Protocol != 6 || rule.MinPort != rule.MaxPort || len(rule.Prefixes) != 1 || rule.Prefixes[0] != netip.PrefixFrom(ip, 32) {
			return false
		}
		allowed[rule.MinPort] = true
	}
	if p.limits == nil {
		p.limits = make(map[netip.Addr]map[uint16]bool)
	}
	p.limits[ip] = allowed
	return true
}

// Validate independent slots without requiring every host in an ordinary
// record to use the same spelling (URL, host/path, or bare address).
func validPolicyTarget(raw, service string) bool {
	raw = strings.TrimSpace(raw)
	if a, b, ok := strings.Cut(raw, "~"); ok {
		lo, le := netip.ParseAddr(a)
		hi, he := netip.ParseAddr(b)
		return le == nil && he == nil && lo.Is4() && hi.Is4() && !hi.Less(lo)
	}
	if pr, err := netip.ParsePrefix(raw); err == nil {
		return pr.Addr().Is4()
	}
	host, ok := resourceAuthority(raw, service)
	if !ok {
		return false
	}
	if strings.Contains(host, ":") {
		h, port, e := net.SplitHostPort(host)
		if e != nil || h == "" || h+":"+port != host {
			return false
		}
		if port != "" {
			if n, e := strconv.ParseUint(port, 10, 16); e != nil || n == 0 {
				return false
			}
		}
		host = h
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Is4()
	}
	name := strings.TrimPrefix(strings.TrimPrefix(host, "*."), ".")
	_, err := NormalizeHost(name)
	return err == nil && strings.Trim(name, "0123456789.") != ""
}

func (p *ResourcePolicy) finishSelection(ctx context.Context, records []policyRecord, raw Resources, excluded map[string]bool, conflicts int) error {
	fail := func(reason string, record, item int) error {
		diag.Printf(ctx, "easyconnect.policy result=failed record=%d item=%d reason=%s", record, item, reason)
		if record > 0 {
			return fmt.Errorf("VPN 资源策略无法安全应用（第 %d 条，第 %d 项）", record, item)
		}
		return errors.New("VPN 资源策略无法安全应用")
	}
	seen := map[string]bool{}
	for i, r := range records {
		relevant := r.Type == "1" || r.Type == "2"
		if !relevant && r.ID == "" {
			continue
		}
		if !validResourceID(r.ID) || seen[r.ID] {
			return fail("resource_id", i+1, 1)
		}
		seen[r.ID] = true
		if !relevant || excluded[r.ID] {
			continue
		}
		switch r.Proto {
		case "0", "1", "2", "-1":
		default:
			return fail("protocol", i+1, 1)
		}
		hs := strings.Split(r.Host, ";")
		if len(hs) > 4096 || len(hs) != strings.Count(r.Port, ";")+1 {
			return fail("count_mismatch", i+1, 1)
		}
		ps := strings.Split(r.Port, ";")
		for j, h := range hs {
			if h == "" && ps[j] == "" && j == len(hs)-1 && j > 0 {
				continue
			}
			if ps[j] == "" && len(hs) == 1 {
				// An explicit inline-only port still narrows a single rule. CIDR
				// grants are also meaningful without ports on a layer 3 resource.
				if prefix, err := netip.ParsePrefix(h); err == nil && prefix.Addr().Is4() && r.Type == "2" {
					continue
				}
				host, ok := resourceAuthority(h, strings.ToLower(r.Service))
				_, port, err := net.SplitHostPort(host)
				if !ok || err != nil || port == "" {
					return fail("missing_port_constraints", i+1, j+1)
				}
			} else if ps[j] == "" {
				return fail("missing_port_constraints", i+1, j+1)
			}
			if !validPolicyTarget(h, strings.ToLower(r.Service)) {
				return fail("target", i+1, j+1)
			}
		}
	}
	for id := range excluded {
		if !seen[id] {
			return fail("selection", 0, 0)
		}
	}
	if p.RestrictedDNS(raw.DNS) {
		return fail("restricted_dns", 0, 0)
	}
	if !p.hasUsableRule() {
		return fail("no_usable_rules", 0, 0)
	}
	p.view = p.selectedResources(raw)
	if p.view == nil {
		return fail("coverage", 0, 0)
	}
	isolated, retained := 0, 0
	for _, ports := range p.limits {
		retained += len(ports)
		if len(ports) == 0 {
			isolated++
		}
	}
	diag.Printf(ctx, "easyconnect.policy.selection conflicts=%d guarded=%d retained=%d isolated=%d excluded=%d", conflicts, len(p.limits), retained, isolated, len(excluded))
	return nil
}

func (p *ResourcePolicy) hasUsableRule() bool {
	for _, r := range p.rules {
		if r.Domain != "" {
			return true
		}
		for _, pr := range r.Prefixes {
			total := uint64(1) << (32 - pr.Bits())
			if total > uint64(len(p.limits)) {
				return true
			}
			for ip, ports := range p.limits {
				if !pr.Contains(ip) {
					continue
				}
				total--
				for n := range ports {
					if (r.Protocol == 0 || r.Protocol == 6) && n >= r.MinPort && n <= r.MaxPort {
						return true
					}
				}
			}
			if total > 0 {
				return true
			}
		}
	}
	return false
}
