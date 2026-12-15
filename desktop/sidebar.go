package main

import (
	"strings"

	"github.com/nsgo-dev/nsgo/base"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/icons/lucide"
	"uneasyconnect/internal/client"
)

func tool(label string, icon *core.SVG, disabled func() bool, press func(core.PressEvent)) core.Node {
	return base.Button{Label: label, TestID: label, Disabled: disabled, OnPress: press, Class: "px-3 py-2 hover:bg-slate-200 disabled:opacity-30", Children: []core.Node{core.Icon{SVG: icon, Class: "size-4 text-slate-700"}}}
}

func (c *controller) sidebar(cx *core.Scope) core.Node {
	search := core.NewSignal(cx, "")
	return box("w-52 bg-slate-50 border-r border-slate-200",
		box("px-4 py-5", text("我的配置", "text-base font-semibold text-slate-800")),
		core.Dynamic(func(*core.Scope) core.Node {
			c.refresh.Get()
			if len(c.paths) < 6 {
				return nil
			}
			return base.Input{Class: "mx-3 mb-3 rounded-md px-2 h-8 bg-white border border-slate-200 text-slate-800", Placeholder: "搜索配置", Value: search.Get, OnChange: search.Set}
		}),
		core.Dynamic(func(*core.Scope) core.Node {
			c.refresh.Get()
			c.changes.Get()
			items := box("px-2 gap-1")
			for _, path := range c.paths {
				name := c.name(path)
				if len(c.paths) >= 6 && !strings.Contains(strings.ToLower(name), strings.ToLower(search.Get())) {
					continue
				}
				bg, fg := "hover:bg-slate-100", "text-slate-700"
				if path == c.path {
					bg, fg = "bg-teal-100", "text-teal-900"
				}
				icon, color := lucide.Shield(), "text-slate-400"
				label := text(name, "text-sm font-medium "+fg)
				detail := box("flex-1", label)
				if s := c.sessions[path]; s != nil {
					color = "text-amber-600"
					if s.state == "已连接" {
						icon, color = lucide.ShieldCheck(), "text-emerald-600"
					}
					detail.Children = append(detail.Children, text(s.state, "text-xs "+color))
				}
				items.Children = append(items.Children, base.Button{Label: name, Class: "flex-row items-center px-3 py-3 rounded-lg gap-2 " + bg, OnPress: func(core.PressEvent) {
					if path != c.path {
						c.leave(cx, func() { c.load(path) })
					}
				}, Children: []core.Node{core.Icon{SVG: icon, Class: "size-4 " + color}, detail}})
			}
			return core.Scroll{Class: "flex-1", Children: []core.Node{items}}
		}),
		box("flex-row items-center border-t border-slate-200 px-1 py-1",
			tool("添加配置", lucide.Plus(), nil, func(core.PressEvent) { c.leave(cx, func() { c.dialog.Set("新建配置") }) }),
			box("w-px h-4 bg-slate-200"),
			tool("删除配置", lucide.Minus(), func() bool { c.refresh.Get(); c.changes.Get(); return c.path == "" || c.pendingDelete != "" }, func(core.PressEvent) { c.dialog.Set("删除配置") }),
			box("flex-1"),
			tool("更多操作", lucide.Ellipsis(), nil, func(e core.PressEvent) { c.more(cx, e.PagePosition) })))
}

func (c *controller) modal(cx *core.Scope) core.Node {
	kind := c.dialog.Get()
	if kind == "" {
		return nil
	}
	closeDialog := func() { c.dialog.Set("") }
	panel := box("w-96 p-6 bg-white rounded-2xl gap-4", text(kind, "text-lg font-semibold text-slate-900"))
	if kind == "删除配置" {
		path := c.path
		label := "删除"
		message := "确定删除「" + c.name(path) + "」？"
		if c.locked() {
			label = "断开并删除"
			message = "「" + c.name(path) + "」正在使用。将先断开连接，再删除配置。"
		}
		panel.Children = append(panel.Children, text(message, "text-sm text-slate-700"),
			box("flex-row justify-end gap-2", button("取消", false, nil, closeDialog),
				base.Button{Class: "rounded-lg bg-red-600 px-4 py-2", Label: label, Children: []core.Node{text(label, "text-sm text-white")}, OnPress: func(core.PressEvent) {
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
				}}))
	} else {
		name := ""
		if kind == "重命名" {
			name = c.name(c.path)
		}
		if kind == "复制配置" {
			name = c.name(c.path) + " 副本"
		}
		warning := core.NewSignal(cx, "")
		panel.Children = append(panel.Children, base.Input{Class: "rounded-lg border border-slate-300 h-10 px-3 text-slate-900", AutoFocus: true, Label: "配置名称", TestID: "配置名称", Placeholder: "配置名称", DefaultValue: name, OnChange: func(s string) { name = s }})
		protocol, mode := core.NewSignal(cx, "easyconnect"), core.NewSignal(cx, "socks")
		if kind == "新建配置" {
			panel.Children = append(panel.Children, core.Dynamic(func(*core.Scope) core.Node {
				return box("gap-3", text("VPN 类型", "text-xs text-slate-500"),
					box("flex-row gap-1", button("EasyConnect", protocol.Get() == "easyconnect", nil, func() { protocol.Set("easyconnect") }), button("aTrust", protocol.Get() == "atrust", nil, func() { protocol.Set("atrust") }), button("TopSAP", protocol.Get() == "topsec", nil, func() { protocol.Set("topsec") })),
					text("接入模式", "text-xs text-slate-500"), box("flex-row gap-2", button("SOCKS5", mode.Get() == "socks", nil, func() { mode.Set("socks") }), button("系统 TUN", mode.Get() == "tun", nil, func() { mode.Set("tun") })))
			}))
		}
		submit := func() {
			name = strings.TrimSpace(name)
			except := ""
			if kind == "重命名" {
				except = c.path
			}
			if err := c.validName(name, except); err != nil {
				warning.Set(err.Error())
				return
			}
			switch kind {
			case "重命名":
				c.app.Storage().SetItem("name:"+c.path, name)
				c.redraw()
			case "复制配置":
				f, err := client.OpenProfile(c.path)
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
		panel.Children = append(panel.Children, core.Text{Class: "text-xs text-red-600", ContentFunc: warning.Get}, box("flex-row justify-end gap-2", button("取消", false, nil, closeDialog), button("确定", true, nil, submit)))
	}
	return core.Modal{Class: "flex-1 items-center justify-center bg-black/30", OnRequestClose: func(string) { closeDialog() }, Children: []core.Node{panel}}
}
