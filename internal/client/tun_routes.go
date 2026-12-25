package client

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	diag "uneasyconnect/internal/diagnostic"
	"uneasyconnect/internal/systemtun"
)

func reportRoute(ctx context.Context, event systemtun.RouteEvent) {
	if fields := event.Diagnostic(); fields != "" {
		diag.Printf(ctx, "tun.route%s", fields)
	}
}

func guardedRouteError(p systemtun.Plan, event systemtun.RouteEvent) error {
	ip := event.Prefix.Addr()
	if !ip.Is4() {
		return systemtun.ErrGuardedRoute
	}
	var hint string
	switch event.Reason {
	case "self":
		hint = "与当前 VPN 分配的 IP 地址相同。请联系管理员检查 VPN 设置。"
	case "dns_conflict":
		hint = "同时用作 DNS 服务器，但 VPN 限制了该地址可用的端口。请检查 DNS 设置。"
	case "excluded":
		hint = "是连接 VPN 服务器所需的地址，不能同时通过当前 VPN 访问。请联系管理员检查 VPN 设置。"
		for _, b := range p.Bypass {
			if b.Contains(ip) {
				hint = "已被分流规则排除，当前 VPN 必须能访问该地址。请检查分流规则。"
				if !b.IsSingleIP() {
					hint = "位于已排除的网段 " + systemtun.RouteTarget(b) + " 内，当前 VPN 必须能访问该地址。请检查分流规则。"
				}
				break
			}
		}
	case "missing":
		hint = "不在当前 VPN 的访问范围内。请检查分流规则。"
	case "limit":
		hint = "无法通过当前 VPN 访问，网络规则已达上限。请减少分流规则后重试。"
	default:
		return systemtun.ErrGuardedRoute
	}
	return &systemtun.SetupError{Stage: "route_verify", Reason: event.Reason, Prefix: event.Prefix, Guarded: true,
		Err: fmt.Errorf("%s %s", ip, hint)}
}

// A skipped address must not appear in the displayed routes or become a
// learned DNS grant. Only a host explicitly marked optional may be yielded.
func (r *tunRuntime) applySkips(p *systemtun.Plan, report systemtun.RouteEvents) error {
	if report.Err != nil || len(report.Skipped) == 0 {
		return report.Err
	}
	for ip := range report.Skipped {
		if p.Manual || !slices.Contains(p.Optional, ip) {
			return fmt.Errorf("当前 VPN 必须能访问 %s，但网络设置未生效。请检查分流规则后重试。", ip)
		}
	}
	routes := slices.DeleteFunc(slices.Clone(p.Routes), func(prefix netip.Prefix) bool {
		return prefix.Bits() == 32 && report.Skipped[prefix.Addr()]
	})
	if len(routes) == 0 || len(p.Routes)-len(routes) != len(report.Skipped) {
		return errors.New("部分网络设置未生效，无法确认哪些地址会通过当前 VPN 访问。请重新连接。")
	}
	r.skipped = report.Skipped
	p.Routes = routes
	if r.owner != nil {
		r.owner.manager.mu.Lock()
		r.owner.plan.Routes = slices.Clone(routes)
		r.owner.manager.mu.Unlock()
	}
	return nil
}

// Group by outcome and owner. Interface names belong in structured diagnostics.
func routeNotice(peers []peerBypass, events []systemtun.RouteEvent) string {
	const samples = 3
	var lines []string
	remaining := samples
	for _, peer := range peers {
		if len(peer.routes) == 0 {
			continue
		}
		if remaining == 0 {
			lines = append(lines, fmt.Sprintf("另有 %d 个地址或网段将继续使用「%s」。", len(peer.routes), peer.name))
			continue
		}
		targets, kind := routeExamples(peer.routes, remaining)
		remaining -= min(len(peer.routes), remaining)
		lines = append(lines, fmt.Sprintf("%s 已由「%s」使用，访问%s时将继续使用「%s」。", targets, peer.name, kind, peer.name))
	}
	var skipped, resolved []netip.Prefix
	for _, event := range events {
		switch event.Action {
		case "skip":
			skipped = append(skipped, event.Prefix)
		case "split", "pin":
			resolved = append(resolved, event.Prefix)
		}
	}
	if len(skipped) != 0 {
		targets, kind := routeExamples(skipped, samples)
		lines = append(lines, targets+" 正由其他 VPN 或网络工具使用，访问"+kind+"时将不会经过当前 VPN。")
	}
	if len(resolved) != 0 {
		targets, kind := routeExamples(resolved, samples)
		lines = append(lines, targets+" 存在网络冲突，已自动处理，访问"+kind+"时将使用当前 VPN。")
	}
	return strings.Join(lines, "\n")
}

func routeExamples(routes []netip.Prefix, samples int) (string, string) {
	kind := "网段"
	if slices.ContainsFunc(routes, netip.Prefix.IsSingleIP) {
		kind = "地址"
	}
	if len(routes) == 1 {
		return systemtun.RouteTarget(routes[0]), "该" + kind
	}
	var examples []string
	for _, p := range routes[:min(samples, len(routes))] {
		examples = append(examples, systemtun.RouteTarget(p))
	}
	text := strings.Join(examples, "、")
	if extra := len(routes) - samples; extra > 0 {
		text += fmt.Sprintf("（另有 %d 个%s）", extra, kind)
	}
	return text, "这些" + kind
}

func peerRouteError(ip netip.Addr, name string) error {
	return &sessionConflict{fmt.Errorf("%s 正由「%s」使用，暂时无法通过当前 VPN 访问该地址。其他连接不受影响。", ip, name)}
}

func dynamicRouteNotice(ip netip.Addr, err error) string {
	if message := SessionConflictMessage(err); message != "" {
		return message
	}
	var hint string
	var setup *systemtun.SetupError
	if errors.As(err, &setup) && systemtun.SetupDiagnostic(err) != "" {
		switch {
		case setup.Source == "tunnel":
			hint = "正由其他 VPN 或网络工具使用"
		case setup.Reason == "already_exists" || setup.Reason == "interface_mismatch":
			hint = "与当前系统的网络设置冲突"
		case setup.Reason == "timeout":
			hint = "的网络设置超时"
		case setup.Reason == "access_denied":
			hint = "的网络设置需要管理员权限"
		}
	}
	if hint != "" {
		return fmt.Sprintf("%s %s，暂时无法通过当前 VPN 访问该地址。其他连接不受影响。", ip, hint)
	}
	return fmt.Sprintf("暂时无法通过当前 VPN 访问 %s。其他连接不受影响。", ip)
}
