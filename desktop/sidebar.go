package main

import (
	"strings"

	"github.com/nsgo-dev/nsgo/base"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/icons/lucide"
	"github.com/nsgo-dev/nsgo/ui"
	"uneasyconnect/internal/client"
)

func (c *controller) sidebar(cx *core.Scope) core.Node {
	search := core.NewSignal(cx, "")
	more := &core.Ref{}
	return box("w-56 bg-inset border-r border-border",
		// Center the 32 pt item without making the sidebar's 12 pt bottom inset scrollable.
		box(headerClass+" overflow-hidden", box("h-11 -mb-3", ui.Sidebar{
			Sections: []ui.SidebarSection{{Items: []ui.SidebarItem{{ID: "overview", Text: "连接概览", Icon: lucide.LayoutDashboard}}}},
			Selected: func() string {
				if c.overview.Get() {
					return "overview"
				}
				return ""
			},
			OnSelect: func(string) { c.overview.Set(true) },
		})),
		box("flex-1 pt-4 gap-2",
			text("我的配置", "px-4 text-sm font-semibold text-text-muted"),
			core.Dynamic(func(*core.Scope) core.Node {
				c.refresh.Get()
				if len(c.paths) < 6 {
					return nil
				}
				return box("px-3", ui.Input{Label: "搜索配置", Placeholder: "搜索配置", Value: search.Get, OnChange: search.Set})
			}),
			ui.Sidebar{
				Selected: func() string {
					c.refresh.Get()
					if c.overview.Get() {
						return ""
					}
					return c.path
				},
				OnSelect: func(path string) {
					c.editProfile(cx, path)
				},
				SectionsFunc: func() []ui.SidebarSection {
					c.refresh.Get()
					group := ui.SidebarSection{}
					for _, path := range c.paths {
						name := c.name(path)
						if len(c.paths) >= 6 && !strings.Contains(strings.ToLower(name), strings.ToLower(search.Get())) {
							continue
						}
						item := ui.SidebarItem{ID: path, Text: name, Content: box("flex-1 flex-row items-center gap-2",
							ui.Icon(lucide.Shield, 16, func() core.Color {
								c.changes.Get()
								if s := c.sessions[path]; s != nil && s.state == "已连接" {
									return cx.Palette().Success
								}
								return cx.Palette().TextMuted
							}),
							core.Text{ContentFunc: func() string { c.refresh.Get(); return c.name(path) }, MaxLines: 1, Class: "flex-1 text-sm"},
							core.Dynamic(func(*core.Scope) core.Node {
								c.changes.Get()
								if session := c.sessions[path]; session != nil {
									return stateBadge(session.state)
								}
								return nil
							}))}
						group.Items = append(group.Items, item)
					}
					return []ui.SidebarSection{group}
				}}),
		text(appName+" "+currentVersion(), "px-4 py-2 text-xs text-text-muted"),
		box(footerClass+" px-3 justify-between",
			ui.Button{Label: "添加配置", TestID: "添加配置", Icon: lucide.Plus, IconSize: 17, Variant: ui.ButtonGhost, OnPress: func() { c.leave(cx, func() { c.dialog.Set("新建配置") }) }},
			ui.Button{Label: "删除配置", TestID: "删除配置", Icon: lucide.Minus, IconSize: 17, Variant: ui.ButtonGhost, Disabled: func() bool {
				c.refresh.Get()
				c.changes.Get()
				return c.overview.Get() || c.path == "" || c.pendingDelete != ""
			}, OnPress: func() { c.profileDialog(c.path, "删除配置") }},
			ui.Button{Label: "更多操作", TestID: "更多操作", Icon: lucide.Ellipsis, IconSize: 17, Variant: ui.ButtonGhost, Ref: more, OnPress: func() {
				more.Measure(func(_, page core.Bounds, ok bool) {
					if ok {
						c.more(cx, page.Origin)
					}
				})
			}}, core.Dynamic(c.updateIcon), iconAction("退出应用", lucide.Power, c.app.RequestQuit)))
}

func (c *controller) modal(cx *core.Scope) core.Node {
	kind := c.dialog.Get()
	if kind == "" {
		return nil
	}
	closeDialog := func() { c.dialog.Set("") }
	panel := ui.Dialog{Title: kind, Open: func() bool { return c.dialog.Get() == kind }, OnOpenChange: func(open bool, _ base.Reason) {
		if !open {
			closeDialog()
		}
	}}
	cancel := button("取消", false, nil, closeDialog)
	if strings.HasPrefix(kind, "字段来源 · ") {
		return c.sourceDialog(cx, panel, cancel)
	}
	path := c.dialogPath
	if kind == "删除配置" {
		label := "删除"
		message := "确定删除「" + c.name(path) + "」？"
		if c.sessions[path] != nil {
			label = "断开并删除"
			message = "「" + c.name(path) + "」正在使用。将先断开连接，再删除配置。"
		}
		panel.Description = message
		panel.Footer = []core.Node{cancel, ui.Button{Text: label, Variant: ui.ButtonDanger, OnPress: func() {
			closeDialog()
			if c.pendingDelete != "" {
				return
			}
			if c.sessions[path] != nil {
				c.pendingDelete = path
				c.stop(path)
				return
			}
			c.remove(path)
		}}}
	} else {
		name := ""
		if kind == "重命名" {
			name = c.name(path)
		}
		if kind == "创建副本" {
			name = c.name(path) + " 副本"
		}
		warning := core.NewSignal(cx, "")
		panel.Children = append(panel.Children, ui.Input{AutoFocus: true, Label: "配置名称", TestID: "配置名称", Placeholder: "配置名称", DefaultValue: name, OnChange: func(s string) { name = s }})
		protocol, mode := core.NewSignal(cx, "easyconnect"), core.NewSignal(cx, "socks")
		if kind == "新建配置" {
			panel.Children = append(panel.Children, section(
				choiceRow("VPN 类型", protocol.Get, protocol.Set, nil, "easyconnect", "EasyConnect", "atrust", "aTrust", "topsec", "TopSAP"),
				choiceRow("接入模式", mode.Get, mode.Set, nil, "socks", "SOCKS5", "tun", "系统 TUN")))
		}
		submit := func() {
			name = strings.TrimSpace(name)
			except := ""
			if kind == "重命名" {
				except = path
			}
			if err := c.validName(name, except); err != nil {
				warning.Set(err.Error())
				return
			}
			switch kind {
			case "重命名":
				c.app.Storage().SetItem("name:"+path, name)
				c.redraw()
			case "创建副本":
				f, err := client.OpenProfile(path)
				if err != nil {
					warning.Set(err.Error())
					return
				}
				f.Path = ""
				c.add(name, f)
				c.save()
			default:
				var f client.ProfileFile
				f.VPN.Protocol = protocol.Get()
				f.Network.Mode = mode.Get()
				f.Network.SocksListen = "127.0.0.1:1081"
				f.Connection.Timeout = "15s"
				c.add(name, f)
			}
			closeDialog()
		}
		panel.Children = append(panel.Children, core.Text{Class: "text-danger", ContentFunc: warning.Get})
		panel.Footer = []core.Node{cancel, button("确定", true, nil, submit)}
	}
	return panel
}
