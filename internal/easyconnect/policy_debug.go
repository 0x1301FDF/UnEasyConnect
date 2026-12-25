package easyconnect

import (
	"context"
	"net/netip"
	"slices"
	"strings"

	diag "uneasyconnect/internal/diagnostic"
)

const maxPolicyEndpoints = 32

// Keep only typed values, never the raw URL, resource ID, or service.
type policyEndpoint struct {
	record, item int
	target       netip.AddrPort
	protocol     byte
	lo, hi       uint16
}

type policyEndpointLog struct {
	conflicts, matches           []policyEndpoint
	totalConflicts, totalMatches int
}

// Called only for conflicting records. Even a rejected record may contain a
// useful numeric pair, but a URL parameter must not be mistaken for a target.
func (d *policyEndpointLog) collect(record int, protocol byte, service string, hosts, ports []string) {
	service = strings.ToLower(service)
	var tail resourceTail
	for i, raw := range hosts {
		raw = strings.TrimSpace(raw)
		if raw == "" || tail.ambiguous(raw) || i >= len(ports) {
			continue
		}
		authority, ok := resourceAuthority(raw, service)
		if !ok {
			continue
		}
		target, err := netip.ParseAddrPort(authority)
		if err != nil || !target.Addr().Is4() || target.String() != authority {
			continue
		}
		lo, hi, ok := policyPortRange(ports[i])
		if !ok {
			continue
		}
		pair := policyEndpoint{record, i + 1, target, protocol, lo, hi}
		if target.Port() < lo || target.Port() > hi {
			d.totalConflicts++
			if len(d.conflicts) < maxPolicyEndpoints {
				d.conflicts = append(d.conflicts, pair)
			}
		} else {
			d.totalMatches++
			if len(d.matches) < maxPolicyEndpoints {
				d.matches = append(d.matches, pair)
			}
		}
	}
}

func (d *policyEndpointLog) emit(ctx context.Context, applied *ResourcePolicy) {
	// Prioritize conflicts even if a long record starts with matching pairs.
	for _, e := range d.conflicts {
		e.emit(ctx, applied, "conflict")
	}
	omitted := d.totalConflicts - len(d.conflicts)
	if applied != nil {
		n := min(len(d.matches), maxPolicyEndpoints-len(d.conflicts))
		for _, e := range d.matches[:n] {
			e.emit(ctx, applied, "match")
		}
		omitted += d.totalMatches - n
	}
	if omitted != 0 {
		diag.Printf(ctx, "easyconnect.policy.endpoint omitted=%d", omitted)
	}
}

func (e policyEndpoint) emit(ctx context.Context, applied *ResourcePolicy, pair string) {
	proto := "any"
	switch e.protocol {
	case 6:
		proto = "tcp"
	case 17:
		proto = "udp"
	case 1:
		proto = "icmp"
	}
	guard, retained := "rejected", false
	if applied != nil {
		ports := applied.limits[e.target.Addr()]
		guard = "isolated"
		if len(ports) > 0 {
			guard = "restricted"
		}
		// A different, matching slot may retain the same inline port.
		retained = ports[e.target.Port()]
	}
	diag.Printf(ctx, "easyconnect.policy.endpoint record=%d item=%d ip=%s proto=%s inline=%d independent=%d~%d pair=%s guard=%s retained=%t",
		e.record, e.item, e.target.Addr(), proto, e.target.Port(), e.lo, e.hi, pair, guard, retained)
}

// DebugRouteRules identifies the advertised IP rules involved in a routing
// decision. These are not a second authorization check. Per-IP restrictions
// still apply, including for addresses inside a larger network.
func (p *ResourcePolicy) DebugRouteRules(ctx context.Context, affected []netip.Prefix) {
	if p == nil || len(affected) == 0 {
		return
	}
	type entry struct {
		prefix netip.Prefix
		proto  byte
		lo, hi uint16
	}
	seen := make(map[entry]bool)
	for _, rule := range p.rules {
		for _, prefix := range rule.Prefixes {
			if !prefix.Addr().Is4() || !slices.ContainsFunc(affected, prefix.Overlaps) {
				continue
			}
			e := entry{prefix, rule.Protocol, rule.MinPort, rule.MaxPort}
			if seen[e] {
				continue
			}
			if len(seen) == maxPolicyEndpoints {
				diag.Printf(ctx, "tun.route.rules truncated=true")
				return
			}
			seen[e] = true
			diag.Printf(ctx, "tun.route.rule prefix=%s protocol=%d ports=%d~%d", prefix, rule.Protocol, rule.MinPort, rule.MaxPort)
		}
	}
}
