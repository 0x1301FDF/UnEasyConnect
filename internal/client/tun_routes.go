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
		hint = "与本次 VPN 虚拟 IP 相同"
	case "dns_conflict":
		hint = "与本次 VPN 的 DNS 服务器重叠"
	case "excluded":
		hint = "与必须排除的 VPN 出口地址重叠"
		for _, b := range p.Bypass {
			if b.Contains(ip) {
				hint = "位于排除网段 " + b.String()
				break
			}
		}
	case "missing":
		hint = "不在本次 VPN 的路由范围内"
	case "limit":
		hint = "无法添加专用路由，已达路由数量上限"
	default:
		return systemtun.ErrGuardedRoute
	}
	return &systemtun.SetupError{Stage: "route_verify", Reason: event.Reason, Prefix: event.Prefix, Guarded: true,
		Err: fmt.Errorf("受限资源 %s %s，已停止连接", ip, hint)}
}

// A skipped address must not appear in the displayed routes or become a
// learned DNS grant. Only a host explicitly marked optional may be yielded.
func (r *tunRuntime) applySkips(p *systemtun.Plan, report systemtun.RouteEvents) error {
	if report.Err != nil || len(report.Skipped) == 0 {
		return report.Err
	}
	for ip := range report.Skipped {
		if p.Manual || !slices.Contains(p.Optional, ip) {
			return errors.New("TUN 未能接管必要的路由，已停止连接")
		}
	}
	routes := slices.DeleteFunc(slices.Clone(p.Routes), func(prefix netip.Prefix) bool {
		return prefix.Bits() == 32 && report.Skipped[prefix.Addr()]
	})
	if len(routes) == 0 || len(p.Routes)-len(routes) != len(report.Skipped) {
		return errors.New("TUN 实际路由与配置不符，已停止连接")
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

// Names and specific interfaces belong in the local UI and session log.
// Only reportRoute sends structured fields to the shareable diagnostic.
func routeNotice(peers []peerBypass, events []systemtun.RouteEvent) string {
	const samples = 3
	var lines []string
	for _, peer := range peers {
		var prefixes []string
		for _, p := range peer.routes[:min(samples, len(peer.routes))] {
			prefixes = append(prefixes, p.String())
		}
		lines = append(lines, fmt.Sprintf("与 UnEasyConnect 配置「%s」冲突，%d 条重叠路由仍由该配置接管（%s）。",
			peer.name, len(peer.routes), strings.Join(prefixes, "、")))
	}
	var skips, splits, reused, pins []string
	for _, event := range events {
		target := event.Prefix.String()
		if event.Prefix.Bits() == 32 {
			target = event.Prefix.Addr().String()
		}
		if event.Interface != "" {
			target += " " + event.Interface
		}
		switch event.Action {
		case "skip":
			skips = append(skips, target)
		case "split":
			splits = append(splits, target)
		case "reuse":
			reused = append(reused, target)
		case "pin":
			pins = append(pins, target)
		}
	}
	examples := func(s []string) string {
		return strings.Join(s[:min(samples, len(s))], "、")
	}
	if len(skips) > 0 {
		lines = append(lines, fmt.Sprintf("已跳过 %d 个由其他隧道接管的地址（%s），这些地址不经本 VPN。", len(skips), examples(skips)))
	}
	if len(splits) > 0 {
		lines = append(lines, "与其他隧道的路由冲突，已拆分网段并由本 VPN 接管（"+examples(splits)+"）。")
	}
	if len(reused) > 0 {
		lines = append(lines, "已复用本 VPN 接口上的已有路由（"+examples(reused)+"）。")
	}
	if len(pins) > 0 {
		lines = append(lines, "已为冲突的地址添加本 VPN 专用路由（"+examples(pins)+"）。")
	}
	return strings.Join(lines, " ")
}

func dynamicRouteNotice(ip netip.Addr, err error) string {
	if message := SessionConflictMessage(err); message != "" {
		return message + "，已拒绝本次域名解析结果。"
	}
	hint := "无法添加"
	var setup *systemtun.SetupError
	if errors.As(err, &setup) && systemtun.SetupDiagnostic(err) != "" {
		switch {
		case setup.Source == "tunnel":
			hint = "与其他隧道冲突"
		case setup.Reason == "already_exists" || setup.Reason == "interface_mismatch":
			hint = "与系统路由冲突"
		case setup.Reason == "timeout":
			hint = "配置超时"
		case setup.Reason == "access_denied":
			hint = "缺少配置权限"
		}
		if iface := setup.RouteInterface(); iface != "" {
			hint += "（" + iface + "）"
		}
	}
	return fmt.Sprintf("动态路由 %s %s，已拒绝本次域名解析结果。", ip, hint)
}
