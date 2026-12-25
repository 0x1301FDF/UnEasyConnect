package systemtun

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// RouteTarget formats a destination for display. Keep the full prefix in diagnostics.
func RouteTarget(p netip.Prefix) string {
	if p.IsSingleIP() {
		return p.Addr().String()
	}
	return p.String()
}

// Conflict compares effective split routes (including DNS /32s) after Normalize.
// Sort copies by start address to avoid a quadratic scan of large route tables.
func Conflict(ip netip.Addr, p Plan, other netip.Addr, q Plan, peerName string) error {
	if !other.IsValid() {
		return nil
	}
	peer := "另一个 VPN"
	if peerName != "" {
		peer = "「" + peerName + "」"
	}
	retry := "请断开" + peer + "后重试，或改用 SOCKS5 模式。"
	if ip == other {
		p.report(RouteEvent{Prefix: netip.PrefixFrom(ip, 32), Action: "failed", Reason: "session_conflict", Source: "session"})
		return fmt.Errorf("当前 VPN 和%s分配到了相同的 IP 地址 %s，无法同时连接。%s", peer, ip, retry)
	}
	if len(p.DNS) > 0 && len(q.DNS) > 0 && len(p.Domains) == 0 && len(q.Domains) == 0 {
		for _, server := range []netip.Addr{p.DNS[0], q.DNS[0]} {
			p.report(RouteEvent{Prefix: netip.PrefixFrom(server, 32), Action: "failed", Reason: "session_conflict", Source: "session", DNS: true})
		}
		return fmt.Errorf("当前 VPN 和%s都需要修改系统默认 DNS。%s", peer, retry)
	}
	names := map[string]bool{}
	for _, a := range slices.Concat(p.Domains, p.Mappings) {
		names[strings.TrimPrefix(strings.ToLower(a), ".")] = true
	}
	for _, b := range slices.Concat(q.Domains, q.Mappings) {
		if names[strings.TrimPrefix(strings.ToLower(b), ".")] {
			return fmt.Errorf("当前 VPN 和%s都需要解析 %s，无法同时生效。请调整域名解析设置，或改用 SOCKS5 模式。", peer, b)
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
			if a[0] == b[0] {
				return fmt.Errorf("当前 VPN 和%s都需要使用 %s，无法同时连接。%s", peer, RouteTarget(a[0]), retry)
			}
			kind := "网段"
			if a[0].IsSingleIP() {
				kind = "地址"
			}
			return fmt.Errorf("当前 VPN 需要访问的%s %s 与%s的 %s 重叠。%s", kind, RouteTarget(a[0]), peer, RouteTarget(b[0]), retry)
		}
		if a[0].Addr().Less(b[0].Addr()) {
			a = a[1:]
		} else {
			b = b[1:]
		}
	}
	return nil
}
