package systemtun

import (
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
		p.report(RouteEvent{Prefix: netip.PrefixFrom(ip, 32), Action: "failed", Reason: "session_conflict", Source: "session"})
		return fmt.Errorf("两个连接的虚拟 IP 都是 %s", ip)
	}
	if len(p.DNS) > 0 && len(q.DNS) > 0 && len(p.Domains) == 0 && len(q.Domains) == 0 {
		for _, server := range []netip.Addr{p.DNS[0], q.DNS[0]} {
			p.report(RouteEvent{Prefix: netip.PrefixFrom(server, 32), Action: "failed", Reason: "session_conflict", Source: "session", DNS: true})
		}
		return fmt.Errorf("两个连接都要求作为默认 DNS（本次 %s，已有 %s），请设置分域解析", p.DNS[0], q.DNS[0])
	}
	names := map[string]bool{}
	for _, a := range slices.Concat(p.Domains, p.Mappings) {
		names[strings.TrimPrefix(strings.ToLower(a), ".")] = true
	}
	for _, b := range slices.Concat(q.Domains, q.Mappings) {
		if names[strings.TrimPrefix(strings.ToLower(b), ".")] {
			return fmt.Errorf("两个连接都要解析域名 %s", b)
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
			p.report(RouteEvent{Prefix: a[0], Action: "failed", Reason: "session_conflict", Source: "session"})
			if a[0] != b[0] {
				p.report(RouteEvent{Prefix: b[0], Action: "failed", Reason: "session_conflict", Source: "session"})
			}
			return fmt.Errorf("本次路由 %s 与已有路由 %s 重叠，请调整分流规则或使用 SOCKS5", a[0], b[0])
		}
		if a[0].Addr().Less(b[0].Addr()) {
			a = a[1:]
		} else {
			b = b[1:]
		}
	}
	return nil
}
