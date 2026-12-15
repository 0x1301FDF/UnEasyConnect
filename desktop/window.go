package main

import (
	"errors"
	"github.com/nsgo-dev/nsgo/base"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/icons/lucide"
	"sort"
	"strings"
	"uneasyconnect/internal/client"
)

func box(class string, nodes ...core.Node) core.View { return core.View{Class: class, Children: nodes} }

func text(s, class string) core.Text { return core.Text{Content: s, Class: class} }

func button(label string, primary bool, disabled func() bool, click func()) core.Node {
	bg, fg := "bg-slate-100 hover:bg-slate-200", "text-slate-700"
	if primary {
		bg, fg = "bg-teal-700 hover:bg-teal-800", "text-white"
	}
	return base.Button{Class: "rounded-lg items-center px-4 py-2 disabled:opacity-50 " + bg, Disabled: disabled, Label: label,
		OnPress: func(core.PressEvent) { click() }, Children: []core.Node{text(label, "text-sm font-semibold "+fg)}}
}

func (c *controller) changed() {
	c.dirty = true
	c.notice.Set("有未保存的修改")
}

func (c *controller) field(label string, value *string, hint string, secret bool) core.Node {
	return box("gap-1.5", text(label, "text-xs font-semibold text-slate-600"),
		base.Input{Label: label, TestID: label, DefaultValue: *value, Placeholder: hint, Masked: secret, Disabled: c.locked, NoAutoCorrect: true,
			Class:    "h-9 border border-slate-200 rounded-lg px-3 bg-white text-sm text-slate-900 focus:border-teal-600",
			OnChange: func(s string) { *value = s; c.changed() }})
}

func (c *controller) choices(current *string, options ...string) core.Node {
	row := box("flex-row gap-2")
	for i := 0; i < len(options); i += 2 {
		value, label := options[i], options[i+1]
		row.Children = append(row.Children, button(label, *current == value, c.locked, func() {
			if *current == value {
				return
			}
			*current = value
			if current == &c.file.VPN.Protocol {
				c.file.VPN.ATrust = nil
				c.file.VPN.EasyConnect = nil
				c.file.VPN.Topsec = nil
				c.file.Connection.Reconnect = nil
			}
			c.changed()
			c.redraw()
		}))
	}
	return row
}

func (c *controller) gateway() core.Node {
	v := &c.file.VPN
	form := box("gap-3", c.choices(&v.Protocol, "easyconnect", "EasyConnect", "atrust", "aTrust", "topsec", "TopSAP"),
		c.field("网关地址", &v.Server, "https://vpn.example.com", false),
		c.field("用户名", &v.Username, "VPN 账号", false),
		c.field("密码", &v.Password, "输入密码", true))
	var extra core.Node
	switch v.Protocol {
	case "easyconnect":
		if v.EasyConnect == nil {
			v.EasyConnect = &client.EasyConnectOptions{}
		}
		extra = c.field("TOTP 密钥", &v.EasyConnect.TOTPSecret, "可选", true)
	case "atrust":
		if v.ATrust == nil {
			v.ATrust = &client.ATrustOptions{}
		}
		extra = c.field("认证域", &v.ATrust.AuthDomain, "可选", false)
	case "topsec":
		if v.Topsec == nil {
			v.Topsec = &client.TopsecOptions{}
		}
		extra = c.field("设备 ID", &v.Topsec.DeviceID, "留空自动生成", false)
	}
	form.Children = append(form.Children, extra, c.field("CA 证书路径", &c.file.Connection.TLS.CA, "可选，PEM 文件", false))
	if v.EasyConnect != nil {
		cert := &v.EasyConnect.Certificate
		form.Children = append(form.Children, c.field("客户端证书", &cert.Cert, "可选，PEM 文件", false), c.field("证书私钥", &cert.Key, "与证书同时填写", false))
	}
	return form
}

func hostText(hosts map[string]string) string {
	var lines []string
	for k, v := range hosts {
		lines = append(lines, k+"="+v)
	}
	sort.Strings(lines)
	return strings.Join(lines, ", ")
}

func (c *controller) applyHosts() error {
	hosts := map[string]string{}
	for _, entry := range strings.FieldsFunc(c.hosts, separator) {
		k, v, ok := strings.Cut(entry, "=")
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if !ok || k == "" || v == "" || hosts[k] != "" {
			return errors.New("域名映射格式应为 域名=IP，多项用逗号分隔，域名不可重复")
		}
		hosts[k] = v
	}
	c.file.Network.Hosts = hosts
	return nil
}

func separator(r rune) bool { return r == ',' || r == '，' || r == '\n' }

func (c *controller) listField(label string, values *[]string, hint string) core.Node {
	return box("gap-1", text(label, "text-xs font-semibold text-slate-600"), base.Input{DefaultValue: strings.Join(*values, ", "), Label: label, TestID: label, Placeholder: hint, Disabled: c.locked, Class: "h-9 px-3 border border-slate-200 rounded-lg text-sm text-slate-900", OnChange: func(s string) {
		parts := strings.FieldsFunc(s, separator)
		*values = nil
		for _, v := range parts {
			if v = strings.TrimSpace(v); v != "" {
				*values = append(*values, v)
			}
		}
		c.changed()
	}})
}

func (c *controller) rules() core.Node {
	n := &c.file.Network
	form := box("gap-3")
	if n.Mode == "tun" {
		r := &n.Routes
		if r.Mode == "" {
			r.Mode = "auto"
		}
		form.Children = append(form.Children, text("路由模式", "text-sm text-slate-600"), c.choices(&r.Mode, "auto", "自动获取", "manual", "手动配置"))
		if r.Mode == "manual" {
			form.Children = append(form.Children, c.listField("包含网段", &r.Include, "10.0.0.0/8, 192.168.0.0/16"))
		}
		form.Children = append(form.Children, c.listField("排除地址", &r.Exclude, "多个 IPv4 地址用逗号分隔"))
	}
	d := &n.DNS
	if d.Mode == "" {
		d.Mode = "disabled"
	}
	form.Children = append(form.Children, text("DNS 模式", "text-sm text-slate-600"), c.choices(&d.Mode, "auto", "自动", "manual", "手动", "disabled", "禁用"))
	if d.Mode == "manual" {
		form.Children = append(form.Children, c.listField("DNS 服务器", &d.Servers, "多个 IPv4 地址用逗号分隔"))
	}
	if d.Mode != "disabled" {
		form.Children = append(form.Children, c.listField("分域后缀", &d.Domains, "example.com, internal.example"))
	}
	form.Children = append(form.Children, c.field("域名映射", &c.hosts, "app.internal=10.20.0.8，多个映射用逗号分隔", false))
	return form
}

func (c *controller) editor() core.Node {
	n, conn := &c.file.Network, &c.file.Connection
	switch c.tab.Get() {
	case "本机接入":
		form := box("gap-4", c.choices(&n.Mode, "socks", "SOCKS5", "tun", "系统 TUN"))
		if n.Mode == "socks" {
			if n.SocksListen == "" {
				n.SocksListen = "127.0.0.1:1081"
			}
			form.Children = append(form.Children, c.field("本地监听地址", &n.SocksListen, "127.0.0.1:1081", false), text("端口填 0 可自动分配，例如 127.0.0.1:0。", "text-xs text-slate-500"))
		} else {
			form.Children = append(form.Children, text("配置系统网卡与路由需要管理员权限。", "text-sm text-slate-600"))
		}
		return form
	case "分流规则", "域名解析":
		return c.rules()
	case "出站方式":
		return c.outbound()

	}
	form := box("gap-4", c.gateway())
	if c.file.VPN.Protocol == "easyconnect" {
		form.Children = append(form.Children, box("flex-row items-center gap-3",
			base.Switch{Label: "自动重连", Disabled: c.locked, Checked: func() bool { c.refresh.Get(); return conn.Reconnect == nil || *conn.Reconnect },
				OnChange: func(on bool) { conn.Reconnect = &on; c.changed(); c.redraw() }, Class: "w-10 h-6 rounded-full bg-slate-300 checked:bg-teal-600", ThumbClass: "size-5 m-0.5 rounded-full bg-white"},
			text("断线后自动重连", "text-sm text-slate-700")))
	}
	return form
}

func (c *controller) flow() core.Node {
	n := &c.file.Network
	mode, rules, summary := "SOCKS5", "域名解析", "DNS 与映射"
	if n.Mode == "tun" {
		mode, rules, summary = "系统 TUN", "分流规则", "自动路由"
		if n.Routes.Mode == "manual" {
			summary = "手动路由"
		}
	}
	protocol := map[string]string{"easyconnect": "EasyConnect", "atrust": "aTrust", "topsec": "TopSAP"}[c.file.VPN.Protocol]
	out := "直连"
	if c.proxy.mode == "socks5" {
		out = "SOCKS5"
	} else if c.proxy.mode == "ssh" {
		out = "SSH"
	}
	row := box("flex-row items-center gap-1")
	for i, item := range []struct {
		name, detail string
		icon         *core.SVG
	}{
		{"本机接入", mode, lucide.Monitor()}, {rules, summary, lucide.Route()}, {"出站方式", out, lucide.Network()}, {"VPN 网关", protocol, lucide.ShieldCheck()},
	} {
		if i > 0 {
			row.Children = append(row.Children, core.Icon{SVG: lucide.ArrowRight(), Class: "size-4 text-slate-400"})
		}
		bg, fg := "bg-white border-slate-200 hover:bg-slate-50", "text-slate-700"
		if item.name == c.tab.Get() {
			bg, fg = "bg-teal-50 border-teal-600", "text-teal-700"
		}
		row.Children = append(row.Children, base.Button{Label: item.name, Class: "flex-1 gap-1.5 items-center rounded-xl border py-4 " + bg, OnPress: func(core.PressEvent) { c.tab.Set(item.name) }, Children: []core.Node{
			core.Icon{SVG: item.icon, Class: "size-6 " + fg}, text(item.name, "font-semibold text-sm "+fg), text(item.detail, "text-xs text-slate-500")}})
	}
	return row
}

func (c *controller) window(cx *core.Scope) core.Node {
	root := box("flex-1 flex-row bg-white", c.sidebar(cx), core.Dynamic(func(*core.Scope) core.Node {
		c.refresh.Get()
		if c.path == "" {
			return box("flex-1 items-center justify-center gap-4", core.Icon{SVG: lucide.Shield(), Class: "size-12 text-teal-600"}, text("添加 VPN 配置", "text-xl font-semibold text-slate-800"), box("flex-row gap-2", button("新建配置", true, nil, func() { c.dialog.Set("新建配置") }), button("导入 YAML", false, nil, func() { c.pick(cx) })), core.Text{Class: "text-sm text-red-600", ContentFunc: c.notice.Get})
		}
		return box("flex-1 p-6 gap-5",
			core.Dynamic(func(*core.Scope) core.Node { return c.sessionHeader(cx) }),
			core.Dynamic(func(*core.Scope) core.Node { c.tab.Get(); c.notice.Get(); return c.flow() }),
			box("flex-1 rounded-xl border border-slate-200 p-5 gap-4",
				core.Text{Class: "text-base font-semibold text-slate-900", ContentFunc: c.tab.Get},
				core.Dynamic(func(*core.Scope) core.Node { return core.Scroll{Class: "flex-1", Children: []core.Node{c.editor()}} })),
			box("flex-row items-center gap-3", core.Text{Class: "flex-1 text-xs text-slate-600", ContentFunc: c.notice.Get},
				button("还原", false, func() bool { c.notice.Get(); return !c.dirty || c.file.Path == "" }, func() { c.load(c.path) }),
				button("保存配置", true, c.locked, func() { c.save() })))
	}), core.Dynamic(func(*core.Scope) core.Node { return c.modal(cx) }))
	root.OnFileDrop = func(uris []string) {
		if len(uris) != 1 {
			return
		}
		f, err := core.FileFromURL(uris[0])
		if err != nil {
			c.notice.Set(err.Error())
			return
		}
		c.leave(cx, func() { c.importFile(f.Path) })
	}
	return root
}
