package main

import (
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/desktop"
	"github.com/nsgo-dev/nsgo/icons/lucide"
	"github.com/nsgo-dev/nsgo/ui"
	"uneasyconnect/internal/client"
)

func (c *controller) showOverview() {
	c.overview.Set(true)
	c.open()
}

func (c *controller) editProfile(cx *core.Scope, path string) {
	if path == c.path {
		c.overview.Set(false)
		return
	}
	c.leave(cx, func() {
		if c.load(path) {
			c.overview.Set(false)
		}
	})
}

func (c *controller) overviewPane(cx *core.Scope) core.Node {
	// Read only when the overview or profile library changes, never on route updates.
	summaries := make(map[string]profileSummary, len(c.paths))
	for _, path := range c.paths {
		summaries[path] = c.profileSummary(path)
	}
	return box("flex-1",
		box(headerClass+" px-6", box("flex-row items-center gap-2",
			core.Text{ContentFunc: c.status.Get, Class: "text-xl font-bold"},
			core.Show{When: func() bool { return len(c.paths) > 0 && !c.active() }, Then: func(*core.Scope) core.Node {
				return text(fmt.Sprintf("%d 个配置", len(c.paths)), "text-sm text-text-muted")
			}},
			box("flex-1"),
			button("全部日志", false, nil, c.openLogs),
			core.Show{When: c.active, Then: func(cx *core.Scope) core.Node {
				return ui.Button{Text: "全部断开", Variant: ui.ButtonGhost, TextStyle: core.Style{Color: cx.Palette().Danger}, OnPress: func() { c.stopAll() }}
			}})),
		core.Scroll{Class: "flex-1", Children: []core.Node{core.Dynamic(func(cx *core.Scope) core.Node {
			c.changes.Get()
			if len(c.paths) == 0 {
				return box("py-20 items-center justify-center gap-4", core.Icon{SVG: lucide.Shield(), Class: "size-12 text-accent"}, text("添加 VPN 配置", "text-xl font-semibold"), box("flex-row gap-2", button("新建配置", true, nil, func() { c.dialog.Set("新建配置") }), button("导入 YAML", false, nil, func() { c.pick(cx) })))
			}
			idleCount := 0
			list := box("px-6 py-4 gap-3")
			idle := box("border border-border rounded-xl")
			for _, path := range c.paths {
				s := c.sessions[path]
				row := c.profileRow(cx, path, summaries[path], s)
				if s == nil {
					idleCount++
					if len(idle.Children) > 0 {
						idle.Children = append(idle.Children, box("mx-4 h-px bg-border"))
					}
					idle.Children = append(idle.Children, row)
					continue
				}
				card := box("border border-border rounded-xl", row)
				if s.state == "已连接" {
					card.Children = append(card.Children, sessionInfo(cx, s))
					if s.tunnel.IP.IsValid() {
						card.Children = append(card.Children, tunnelDetails(cx, s))
					}
				}
				list.Children = append(list.Children, card)
			}
			if idleCount > 0 {
				if idleCount < len(c.paths) {
					list.Children = append(list.Children, text(fmt.Sprintf("未连接 · %d", idleCount), "text-sm text-text-muted font-semibold"))
				}
				list.Children = append(list.Children, idle)
			}
			return list
		})}},
		core.Dynamic(func(*core.Scope) core.Node {
			if msg := c.notice.Get(); msg != "" {
				return text(msg, "px-6 py-2 text-xs text-text-muted")
			}
			return nil
		}))
}

func iconAction(label string, icon func() *core.SVG, click func()) core.Node {
	return ui.Tooltip{Text: label, Trigger: ui.Button{Icon: icon, Label: label, Variant: ui.ButtonGhost, OnPress: click}}
}

func stateBadge(state string) core.Node {
	variant := ui.BadgeWarn
	if state == "已连接" {
		variant = ui.BadgeSuccess
	}
	return box("justify-center", ui.Badge{Text: state, Variant: variant})
}

type profileSummary struct{ protocol, mode string }

func (c *controller) profileSummary(path string) profileSummary {
	f := c.file
	if path != c.path {
		var err error
		f, err = client.OpenProfile(path)
		if err != nil {
			return profileSummary{}
		}
	}
	return profileSummary{protocolName(f.VPN.Protocol), map[string]string{"socks": "SOCKS5", "tun": "TUN", "web": "网页应用"}[f.Network.Mode]}
}

func (p profileSummary) label(s *connection) string {
	if s != nil {
		if s.protocol != "" {
			p.protocol = s.protocol
		}
		if s.listen != "" {
			p.mode = "SOCKS5"
		} else if s.tunnel.IP.IsValid() {
			p.mode = "TUN"
		}
	}
	if p.protocol == "" || p.mode == "" {
		return p.protocol + p.mode
	}
	return p.protocol + " · " + p.mode
}

func (c *controller) profileActions(cx *core.Scope, path string) core.Node {
	ref := &core.Ref{}
	label := c.name(path) + "的更多操作"
	return ui.Tooltip{Text: "更多操作", Trigger: ui.Button{
		Icon: lucide.Ellipsis, Label: label, TestID: label, Variant: ui.ButtonGhost, Ref: ref,
		OnPress: func() {
			ref.Measure(func(_, page core.Bounds, ok bool) {
				if !ok {
					return
				}
				desktop.PopupMenu(cx, []desktop.MenuItem{
					c.renameItem(path),
					c.duplicateItem(cx, path),
					{Separator: true},
					{Label: "删除…", Disabled: c.pendingDelete != "", OnSelect: func() { c.profileDialog(path, "删除配置") }},
				}, page.Origin, nil)
			})
		},
	}}
}

func (c *controller) profileRow(cx *core.Scope, path string, summary profileSummary, s *connection) core.View {
	row := box("flex-row items-center px-4 h-13 gap-2",
		core.Text{Content: c.name(path), MaxLines: 1, Class: "text-base font-medium", Style: core.Style{FlexShrink: core.Shrink(1)}})
	if label := summary.label(s); label != "" {
		row.Children = append(row.Children, text(label, "text-sm text-text-muted"))
	}
	if s != nil {
		row.Children = append(row.Children, stateBadge(s.state))
	}
	const secondary = "opacity-60 hover:opacity-100 focus-within:opacity-100"
	row.Children = append(row.Children, box("flex-1"),
		box(secondary, iconAction("配置", lucide.Settings, func() { c.editProfile(cx, path) })),
		box(secondary, iconAction("日志", lucide.FileText, func() { c.showLogs(path) })),
		box(secondary, c.profileActions(cx, path)))
	if s != nil {
		row.Children = append(row.Children, ui.Button{Text: "断开连接", Variant: ui.ButtonGhost, TextStyle: core.Style{Color: cx.Palette().Danger}, Disabled: func() bool { return s.state == "正在断开" }, OnPress: func() { c.stop(path) }})
	} else {
		row.Children = append(row.Children, button("连接", true, func() bool { c.notice.Get(); return path == c.path && (c.dirty || c.file.Path == "") }, func() { c.connect(path) }))
	}
	return row
}

func sessionInfo(cx *core.Scope, s *connection) core.Node {
	row := box("flex-row items-center gap-3",
		core.Text{Content: s.gateway, Class: "flex-1 text-sm text-text-muted", MaxLines: 1, Selectable: core.SelectableOn})
	if addr := s.listen; addr != "" {
		row.Children = append(row.Children, button(addr+" · 复制", false, nil, func() { cx.SetClipboard(addr) }))
	} else if s.tunnel.IP.IsValid() {
		row.Children = append(row.Children, text(s.tunnel.Interface, "text-sm"), text("虚拟 IP", "text-xs text-text-muted"), core.Text{Content: s.tunnel.IP.String(), Class: "text-sm font-mono", Selectable: core.SelectableOn})
	}
	if !s.connectedAt.IsZero() {
		start := s.connectedAt
		elapsed := core.NewSignal(cx, "")
		var tick func()
		tick = func() {
			sec := int(cx.Now().Sub(start) / time.Second)
			elapsed.Set(fmt.Sprintf("%02d:%02d:%02d", sec/3600, sec/60%60, sec%60))
			cx.AfterFunc(time.Second, tick)
		}
		tick()
		row.Children = append(row.Children, core.Icon{SVG: lucide.Clock(), Class: "size-4 text-text-muted"}, core.Text{ContentFunc: elapsed.Get, Class: "font-mono text-sm"})
	}
	details := box("px-4 pb-3 gap-1", row)
	if len(s.tunnel.DNS) > 0 {
		dns := make([]string, len(s.tunnel.DNS))
		for i, ip := range s.tunnel.DNS {
			dns[i] = ip.String()
		}
		details.Children = append(details.Children, box("flex-row gap-3", text("DNS", "text-xs text-text-muted"), core.Text{Content: strings.Join(dns, "    "), Class: "flex-1 font-mono text-xs", Selectable: core.SelectableOn}))
	}
	if len(s.webApps) > 0 && s.state == "已连接" {
		show := core.NewSignal(cx, false)
		details.Children = append(details.Children, core.Dynamic(func(cx *core.Scope) core.Node {
			list := box("gap-1", ui.Button{Text: fmt.Sprintf("网页应用 · %d", len(s.webApps)), Variant: ui.ButtonGhost, OnPress: func() { show.Set(!show.GetUntracked()) }})
			if show.Get() {
				for _, app := range s.webApps {
					list.Children = append(list.Children, box("flex-row items-center gap-2", text(app.Name, "text-sm font-semibold"), core.Text{Content: app.Address, Class: "flex-1 text-xs", MaxLines: 1, Selectable: core.SelectableOn}, button("浏览器打开", false, nil, func() { cx.OpenURL(app.Address, nil) })))
				}
			}
			return list
		}))
	}
	return details
}

func tunnelDetails(cx *core.Scope, s *connection) core.Node {
	routes := s.tunnel.Routes
	const limit = 6
	expanded := core.NewSignal(cx, s.expanded)
	return core.Dynamic(func(*core.Scope) core.Node {
		n := len(routes)
		heading := box("flex-row items-center gap-2", core.Icon{SVG: lucide.Route(), Class: "size-4 text-text-muted"}, text(fmt.Sprintf("系统路由 · %d 条", n), "flex-1 text-sm font-semibold"))
		if n > limit {
			label := "收起"
			if !expanded.Get() {
				n = limit
				label = "展开全部"
			}
			heading.Children = append(heading.Children, ui.Button{Text: label, Variant: ui.ButtonGhost, OnPress: func() { s.expanded = !s.expanded; expanded.Set(s.expanded) }})
		}
		if n > 0 {
			heading.Children = append(heading.Children, iconAction("复制路由", lucide.Copy, func() {
				lines := make([]string, len(routes))
				for i, r := range routes {
					lines[i] = r.String()
				}
				cx.SetClipboard(strings.Join(lines, "\n"))
			}))
		}
		details := box("border-t border-border mx-4 pt-1 pb-2 gap-1", heading)
		if n > 0 {
			details.Children = append(details.Children, routeGrid(routes[:n]))
		}
		return details
	})
}

func routeGrid(routes []netip.Prefix) core.View {
	// Keep one selectable text node per column, even for large route tables.
	var columns [3][]string
	for len(routes) > 0 {
		width := min(len(columns), len(routes))
		if len(routes) == 4 {
			width = 2 // Finish with two pairs instead of a lone last entry.
		}
		for i, route := range routes[:width] {
			columns[i] = append(columns[i], route.String())
		}
		routes = routes[width:]
	}
	grid := box("flex-row gap-6")
	for _, lines := range columns {
		if len(lines) > 0 {
			grid.Children = append(grid.Children, core.Text{
				Content: strings.Join(lines, "\n"), Class: "min-w-40 text-sm font-mono", Selectable: core.SelectableOn,
			})
		}
	}
	return grid
}
