package main

import (
	"fmt"
	"strings"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/icons/lucide"
	"github.com/nsgo-dev/nsgo/ui"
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
	return box("flex-1",
		box(headerClass+" px-6", box("flex-row items-center gap-2",
			core.Text{ContentFunc: c.status.Get, Class: "flex-1 text-xl font-bold"},
			button("全部日志", false, nil, c.openLogs),
			ui.Button{Text: "全部断开", Variant: ui.ButtonGhost, TextStyle: core.Style{Color: cx.Palette().Danger}, Disabled: func() bool { return !c.active() }, OnPress: func() { c.stopAll() }})),
		core.Scroll{Class: "flex-1", Children: []core.Node{core.Dynamic(func(cx *core.Scope) core.Node {
			c.changes.Get()
			if len(c.paths) == 0 {
				return box("py-20 items-center justify-center gap-4", core.Icon{SVG: lucide.Shield(), Class: "size-12 text-accent"}, text("添加 VPN 配置", "text-xl font-semibold"), box("flex-row gap-2", button("新建配置", true, nil, func() { c.dialog.Set("新建配置") }), button("导入 YAML", false, nil, func() { c.pick(cx) })))
			}
			idleCount := 0
			list := box("px-5 py-4 gap-3")
			idle := box("border border-border rounded-xl")
			for _, path := range c.paths {
				s := c.sessions[path]
				if s == nil {
					idleCount++
					row := c.profileRow(cx, path, nil)
					if len(idle.Children) > 0 {
						idle.Children = append(idle.Children, box("h-px bg-border"))
					}
					idle.Children = append(idle.Children, row)
					continue
				}
				card := box("border border-border rounded-xl", c.profileRow(cx, path, s))
				if s.state == "已连接" {
					card.Children = append(card.Children, sessionInfo(cx, s))
					if s.tunnel.IP.IsValid() {
						card.Children = append(card.Children, tunnelDetails(cx, s))
					}
				}
				list.Children = append(list.Children, card)
			}
			if len(idle.Children) > 0 {
				list.Children = append(list.Children, text(fmt.Sprintf("未连接 · %d", idleCount), "text-sm text-text-muted font-semibold"), idle)
			}
			return list
		})}},
		core.Dynamic(func(*core.Scope) core.Node {
			if msg := c.notice.Get(); msg != "" {
				return text(msg, "px-5 py-2 text-xs text-text-muted")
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

func (c *controller) profileRow(cx *core.Scope, path string, s *connection) core.View {
	row := box("flex-row items-center px-4 py-2 gap-2",
		core.Icon{SVG: lucide.Shield(), Class: "size-4 text-accent"},
		core.Text{Content: c.name(path), MaxLines: 1, Class: "text-base font-semibold", Style: core.Style{FlexShrink: core.Shrink(1)}})
	if s != nil {
		row.Children = append(row.Children, stateBadge(s.state))
	}
	row.Children = append(row.Children, box("flex-1"), iconAction("配置", lucide.Settings, func() { c.editProfile(cx, path) }),
		iconAction("日志", lucide.FileText, func() { c.showLogs(path) }))
	if s != nil {
		row.Children = append(row.Children, ui.Button{Text: "断开连接", Variant: ui.ButtonGhost, TextStyle: core.Style{Color: cx.Palette().Danger}, Disabled: func() bool { return s.state == "正在断开" }, OnPress: func() { c.stop(path) }})
	} else {
		row.Children = append(row.Children, button("连接", true, func() bool { c.notice.Get(); return path == c.path && (c.dirty || c.file.Path == "") }, func() { c.connect(path) }))
	}
	return row
}

func sessionInfo(cx *core.Scope, s *connection) core.Node {
	row := box("flex-row items-center gap-3", text(s.protocol, "text-sm font-semibold"),
		core.Text{Content: s.gateway, Class: "flex-1 text-sm text-text-muted", MaxLines: 1, Selectable: core.SelectableOn})
	if addr := s.listen; addr != "" {
		row.Children = append(row.Children, text("SOCKS5", "text-sm"), button(addr+" · 复制", false, nil, func() { cx.SetClipboard(addr) }))
	} else if s.tunnel.IP.IsValid() {
		row.Children = append(row.Children, text("TUN", "text-xs text-text-muted"), text(s.tunnel.Interface, "text-sm"), text("虚拟 IP", "text-xs text-text-muted"), core.Text{Content: s.tunnel.IP.String(), Class: "text-sm font-mono", Selectable: core.SelectableOn})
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
		details := box("border-t border-border px-4 pt-1 pb-2 gap-1", heading)
		if n > 0 {
			grid := box("flex-row gap-2")
			for col := 0; col < 3; col++ {
				var lines []string
				for i := col; i < n; i += 3 {
					lines = append(lines, routes[i].String())
				}
				grid.Children = append(grid.Children, core.Text{Content: strings.Join(lines, "\n"), Class: "flex-1 text-sm font-mono", Selectable: core.SelectableOn})
			}
			details.Children = append(details.Children, grid)
		}
		return details
	})
}
