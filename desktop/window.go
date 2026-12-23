package main

import (
	"errors"
	"sort"
	"strings"

	"github.com/nsgo-dev/nsgo/base"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/icons/lucide"
	"github.com/nsgo-dev/nsgo/ui"
	"uneasyconnect/internal/client"
)

func box(class string, nodes ...core.Node) core.View { return core.View{Class: class, Children: nodes} }

func text(s, class string) core.Text { return core.Text{Content: s, Class: class} }

func button(label string, primary bool, disabled func() bool, click func()) core.Node {
	variant := ui.ButtonSecondary
	if primary {
		variant = ui.ButtonPrimary
	}
	return ui.Button{Text: label, Variant: variant, Disabled: disabled, OnPress: click}
}

func section(rows ...core.Node) ui.FormSection { return ui.FormSection{Children: rows} }

func (c *controller) changed() {
	c.dirty = true
	c.notice.Set("有未保存的修改")
}

func (c *controller) field(label string, value *string, hint string, secret bool) ui.FormField {
	return ui.FormField{Title: label, Input: base.Input{TestID: label, DefaultValue: *value, Placeholder: hint, Masked: secret, Disabled: c.locked, NoAutoCorrect: true,
		OnChange: func(s string) { *value = s; c.changed() }}}
}

func choiceRow(title string, get func() string, set func(string), disabled func() bool, options ...string) core.Node {
	tabs := ui.Tabs[string]{Label: title, Value: get, OnChange: set}
	for i := 0; i < len(options); i += 2 {
		tabs.Options = append(tabs.Options, ui.Option[string]{Value: options[i], Label: options[i+1], Disabled: disabled})
	}
	return ui.FormRow{Title: title, Control: tabs}
}

func (c *controller) choices(title string, current *string, options ...string) core.Node {
	return choiceRow(title, func() string { return *current }, func(value string) {
		*current = value
		if current == &c.file.VPN.Protocol {
			if value == "topsec" {
				c.file.VPN.TOTPSecret = ""
			}
			if c.file.Network.Mode == "web" {
				c.file.Network.Mode = "socks"
			}
			c.file.VPN.ATrust = nil
			c.file.VPN.EasyConnect = nil
			c.file.VPN.Topsec = nil
		}
		c.changed()
		c.redraw()
	}, c.locked, options...)
}

func gatewayHint(message string) core.Node {
	return box("px-3 py-2", text(message, "text-xs text-text-muted"))
}

var aTrustLoginGroups = []struct {
	label   string
	methods []string
}{
	{"常规", []string{"password", "账号密码", "sms", "手机号短信", "cert", "证书", "qrcode", "扫码"}},
	{"浏览器登录", []string{"cas", "CAS", "oauth2", "OAuth2", "https_oauth2", "HTTPS OAuth2"}},
	{"第三方登录", []string{"dingtalk", "钉钉", "govDingtalk", "浙政钉", "qywechat", "企业微信", "feishu", "飞书"}},
	{"官方客户端", []string{"one_key", "一键登录", "portal", "浏览器交接"}},
}

func (c *controller) gateway() ui.FormSection {
	v := &c.file.VPN
	form := section(c.choices("VPN 类型", &v.Protocol, "easyconnect", "EasyConnect", "atrust", "aTrust", "topsec", "TopSAP"),
		c.field("网关地址", &v.Server, "https://vpn.example.com", false))
	if v.Protocol == "atrust" {
		if v.ATrust == nil {
			v.ATrust = &client.ATrustOptions{}
		}
		method := v.ATrust.LoginMethod
		if method == "" {
			method = "password"
		}
		setMethod := func(next string) {
			if next == method {
				return
			}
			v.Username, v.Password, v.ATrust.AuthDomain = "", "", ""
			v.ATrust.LoginMethod = next
			c.changed()
			c.redraw()
		}
		// A category's value is its default login method. Derive the active
		// category from the profile so both rows always reflect the same choice.
		var categories, methods []string
		var category string
		for _, group := range aTrustLoginGroups {
			categories = append(categories, group.methods[0], group.label)
			for i := 0; i < len(group.methods); i += 2 {
				if group.methods[i] == method {
					category, methods = group.methods[0], group.methods
					break
				}
			}
		}
		form.Children = append(form.Children,
			choiceRow("登录类别", func() string { return category }, setMethod, c.locked, categories...),
			choiceRow("登录方式", func() string { return method }, setMethod, c.locked, methods...))
	}
	switch {
	case v.Protocol == "atrust" && v.ATrust.LoginMethod == "sms":
		form.Children = append(form.Children, c.field("手机号", &v.Username, "手机号或区号-手机号", false))
	case v.Protocol == "atrust" && v.ATrust.LoginMethod == "qrcode":
		form.Children = append(form.Children, gatewayHint("连接时使用手机扫码并确认登录。"))
	case v.Protocol == "atrust" && v.ATrust.LoginMethod == "cert":
		form.Children = append(form.Children, gatewayHint("请在高级设置中填写证书及私钥路径。"))
	case v.Protocol == "atrust" && (v.ATrust.LoginMethod == "one_key" || v.ATrust.LoginMethod == "portal"):
		form.Children = append(form.Children, gatewayHint("需要本机官方客户端使用同一网关。确认后通过本机服务交接登录状态。"))
	case v.Protocol == "atrust" && v.ATrust.BrowserLogin():
		form.Children = append(form.Children, gatewayHint("连接时在浏览器完成认证，再粘贴网关回调地址。"))
	default:
		form.Children = append(form.Children, c.field("用户名", &v.Username, "VPN 账号", false), c.field("密码", &v.Password, "输入密码", true))
	}
	if v.Protocol == "easyconnect" || v.Protocol == "atrust" {
		form.Children = append(form.Children, c.field("TOTP 密钥", &v.TOTPSecret, "Base32 密钥或 otpauth://totp/ 链接", true))
	}
	switch v.Protocol {
	case "easyconnect":
		if v.EasyConnect == nil {
			v.EasyConnect = &client.EasyConnectOptions{}
		}
	case "atrust":

		form.Children = append(form.Children, c.field("认证域", &v.ATrust.AuthDomain, "留空自动获取，多域时登录选择", false), c.field("设备 ID", &v.ATrust.DeviceID, "留空自动生成并复用", false))
	case "topsec":
		if v.Topsec == nil {
			v.Topsec = &client.TopsecOptions{}
		}
		form.Children = append(form.Children, c.field("设备 ID", &v.Topsec.DeviceID, "留空自动生成", false))
	}
	switch {
	case v.Protocol == "atrust" && v.ATrust.LoginMethod == "sms":
		form.Children = append(form.Children, gatewayHint("手机号登录需要手动输入短信验证码，断线后请手动连接。"))
	case v.Protocol == "atrust" && (v.ATrust.BrowserLogin() || v.ATrust.LoginMethod == "cert" || v.ATrust.LoginMethod == "qrcode"):
		form.Children = append(form.Children, gatewayHint("断线后请手动重新连接。"))
	default:
		conn := &c.file.Connection
		form.Children = append(form.Children, ui.FormRow{Title: "断线后自动重连", Control: ui.Switch{
			Label: "自动重连", TestID: "自动重连", Disabled: c.locked,
			Checked:  func() bool { c.refresh.Get(); return conn.Reconnect == nil || *conn.Reconnect },
			OnChange: func(on bool) { conn.Reconnect = &on; c.changed(); c.redraw() },
		}})
	}

	// Collapsible insets both the trigger and content by 2 pt. Match the 12 pt form inset.
	advanced := c.gatewayAdvanced()
	advanced.Style.Margin.Left = -2
	form.Children = append(form.Children, ui.Collapsible{
		// The trigger adds 4 pt above and below its children in a 40 pt form row.
		Trigger: []core.Node{core.View{
			Style:    core.Style{MinHeight: core.Pt(32), JustifyContent: core.JustifyCenter, Padding: core.Edges{Left: 10}},
			Children: []core.Node{core.Text{Content: "高级设置", Style: ui.TypeBody}},
		}},
		Text: "高级设置", Open: c.advanced.Get, OnOpenChange: c.advanced.Set, Content: advanced,
	})
	return form
}

func certificateField(field ui.FormField, detail string) core.Node {
	children := []core.Node{field}
	if detail != "" {
		children = append(children, core.Text{Content: detail, Class: "text-text-muted", Style: core.Style{
			FontSize: 11.5, LineHeight: 15, Padding: core.Edges{Left: 12, Right: 12, Bottom: 6},
		}})
	}
	return core.View{Children: children, StyleFunc: func() core.Style {
		if field.Input.Disabled() {
			return core.Style{Opacity: core.Alpha(0.55)}
		}
		return core.Style{}
	}}
}

func (c *controller) gatewayAdvanced() ui.FormSection {
	v := &c.file.VPN
	form := section()
	tls := &c.file.Connection.TLS
	ignoreErrors := func() bool {
		c.refresh.Get()
		return tls.Verify != nil && !*tls.Verify
	}
	pin := c.field("网关证书指纹", &tls.Fingerprint, "SHA-256，多个指纹用英文逗号分隔", false)
	if ignoreErrors() {
		pin.Input.DefaultValue = c.suspendedFingerprint
	}
	pin.Input.Disabled = func() bool { return c.locked() || ignoreErrors() }
	pin.Input.OnChange = func(s string) {
		tls.Fingerprint = s
		c.changed()
		c.pinChanged.Set(c.pinChanged.GetUntracked() + 1)
	}
	pinned := func() bool { c.pinChanged.Get(); return tls.Fingerprint != "" }
	ca := c.field("CA 证书路径", &tls.CA, "可选，PEM 文件", false)
	ca.Input.Disabled = func() bool { return c.locked() || ignoreErrors() || pinned() }
	warning := "开启后无法验证网关身份，建议优先配置 CA 证书。"
	if c.suspendedFingerprint != "" {
		warning = "开启后无法验证网关身份，保存配置将移除已填指纹。"
	}
	form.Children = append(form.Children,
		ui.FormRow{Title: "忽略网关证书错误", Detail: warning, Control: ui.Switch{
			Label: "忽略网关证书错误", TestID: "忽略网关证书错误", Disabled: c.locked,
			Checked: ignoreErrors,
			OnChange: func(ignore bool) {
				// A profile cannot enable both modes. Keep the draft until the editor changes profiles.
				if ignore {
					c.suspendedFingerprint, tls.Fingerprint = tls.Fingerprint, ""
				} else {
					tls.Fingerprint, c.suspendedFingerprint = c.suspendedFingerprint, ""
				}
				verify := !ignore
				tls.Verify = &verify
				c.changed()
				c.redraw()
			},
		}},
		certificateField(pin, "填写后仅核对证书指纹，跳过 CA、有效期和域名检查。请通过可信渠道确认指纹。"),
		certificateField(ca, ""),
	)
	if v.ATrust != nil {
		captcha := &v.ATrust.CaptchaType
		form.Children = append(form.Children, choiceRow("图片验证码", func() string {
			if *captcha == "" {
				return "auto"
			}
			return *captcha
		}, func(mode string) { *captcha = mode; c.changed(); c.redraw() }, c.locked, "auto", "自动", "text", "字符", "click", "点选"))
		cert := &v.ATrust.Certificate
		form.Children = append(form.Children, c.field("客户端证书", &cert.Cert, "PEM 文件", false), c.field("证书私钥", &cert.Key, "与证书同时填写", false))
	}
	if v.EasyConnect != nil {
		ec := v.EasyConnect
		cert := &ec.Certificate
		form.Children = append(form.Children, c.field("客户端证书", &cert.Cert, "可选，PEM 文件", false), c.field("证书私钥", &cert.Key, "与证书同时填写", false))
		form.Children = append(form.Children, ui.FormRow{Title: "手动指定硬件特征码", Detail: "默认自动采集本机设备信息。", Control: ui.Switch{
			Label: "手动指定硬件特征码", TestID: "手动指定硬件特征码", Disabled: c.locked, Checked: func() bool { c.refresh.Get(); return ec.HID != nil },
			OnChange: func(on bool) {
				if on {
					ec.HID = &client.EasyConnectHIDOptions{}
				} else {
					ec.HID = nil
				}
				c.changed()
				c.redraw()
			},
		}})
		if hid := ec.HID; hid != nil {
			form.Children = append(form.Children, c.field("硬件特征码", &hid.ID, "1 至 5 组 32 位十六进制字符，连续填写", false),
				c.field("MAC 地址", &hid.MAC, "可选，如 02:00:00:00:00:01", false),
				c.field("主机名", &hid.HostName, "可选，填写原文", false))
		}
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
	return ui.FormField{Title: label, Input: base.Input{DefaultValue: strings.Join(*values, ", "), Label: label, TestID: label, Placeholder: hint, Disabled: c.locked, OnChange: func(s string) {
		parts := strings.FieldsFunc(s, separator)
		*values = nil
		for _, v := range parts {
			if v = strings.TrimSpace(v); v != "" {
				*values = append(*values, v)
			}
		}
		c.changed()
	}}}
}

func (c *controller) rules() ui.FormSection {
	n := &c.file.Network
	form := section()
	if n.Mode == "tun" {
		r := &n.Routes
		if r.Mode == "" {
			r.Mode = "auto"
		}
		form.Children = append(form.Children, c.choices("路由模式", &r.Mode, "auto", "自动获取", "manual", "手动配置"))
		if r.Mode == "manual" {
			form.Children = append(form.Children, c.listField("包含网段", &r.Include, "10.0.0.0/8, 192.168.0.0/16"))
		}
		form.Children = append(form.Children, c.listField("排除地址", &r.Exclude, "多个 IPv4 地址用逗号分隔"))
	}
	d := &n.DNS
	if d.Mode == "" {
		d.Mode = "disabled"
	}
	form.Children = append(form.Children, c.choices("DNS 模式", &d.Mode, "auto", "自动", "manual", "手动", "disabled", "禁用"))
	if d.Mode == "manual" {
		form.Children = append(form.Children, c.listField("DNS 服务器", &d.Servers, "多个 IPv4 地址用逗号分隔"))
	}
	if d.Mode != "disabled" {
		form.Children = append(form.Children, c.listField("分域后缀", &d.Domains, "example.com, internal.example"))
	}
	form.Children = append(form.Children, c.field("域名映射", &c.hosts, "app.internal=10.20.0.8，多个映射用逗号分隔", false))
	return form
}

func (c *controller) editor() ui.FormSection {
	n := &c.file.Network
	switch c.tab.Get() {
	case "本机接入":
		modes := []string{"socks", "SOCKS5", "tun", "系统 TUN"}
		if c.file.VPN.Protocol == "atrust" {
			modes = append(modes, "web", "网页应用")
		}
		form := section(c.choices("接入模式", &n.Mode, modes...))
		if n.Mode == "web" {
			form.Footer = "仅保持网页应用会话，不创建隧道。浏览器可能需要单独登录。"
			return form
		}
		if n.Mode == "socks" {
			if n.SocksListen == "" {
				n.SocksListen = "127.0.0.1:1081"
			}
			form.Children = append(form.Children, c.field("本地监听地址", &n.SocksListen, "127.0.0.1:1081", false))
			form.Footer = "端口填 0 可自动分配，例如 127.0.0.1:0。"
		} else {
			form.Footer = "连接时按系统提示临时授权。最后一个 TUN 连接断开后，辅助进程自动退出。"
		}
		return form
	case "分流规则", "域名解析":
		if n.Mode == "web" {
			return section(text("网页应用使用浏览器的网络与 DNS 设置。", "text-sm"))
		}
		return c.rules()
	case "出站方式":
		return c.outbound()
	}
	return c.gateway()
}

func protocolName(protocol string) string {
	return map[string]string{"easyconnect": "EasyConnect", "atrust": "aTrust", "topsec": "TopSAP"}[protocol]
}

func (c *controller) flow() core.Node {
	n := &c.file.Network
	mode, rules, summary := "SOCKS5", "域名解析", "DNS 与映射"
	if n.Mode == "web" {
		mode, summary = "网页应用", "浏览器设置"
	}
	if n.Mode == "tun" {
		mode, rules, summary = "系统 TUN", "分流规则", "自动路由"
		if n.Routes.Mode == "manual" {
			summary = "手动路由"
		}
	}
	protocol := protocolName(c.file.VPN.Protocol)
	out := "直连"
	if c.proxy.mode == "socks5" {
		out = "SOCKS5"
	} else if c.proxy.mode == "ssh" {
		out = "SSH"
	}
	// Keep each step's label and live summary inside the same hit target.
	row := box("flex-row items-center gap-1")
	for i, item := range []struct {
		name, detail string
		icon         *core.SVG
	}{
		{"本机接入", mode, lucide.Monitor()},
		{rules, summary, lucide.Route()},
		{"出站方式", out, lucide.Network()},
		{"VPN 网关", protocol, lucide.ShieldCheck()},
	} {
		if i > 0 {
			row.Children = append(row.Children, core.Icon{SVG: lucide.ArrowRight(), Class: "size-4 text-text-muted"})
		}
		selected := func() bool { return c.tab.Get() == item.name }
		frame, ink := "border-border hover:bg-surface-hover", "text-text"
		if selected() {
			frame, ink = "border-accent bg-accent/5", "text-accent"
		}
		row.Children = append(row.Children, base.Button{
			Label: item.name, Selected: selected, OnPress: func(core.PressEvent) { c.tab.Set(item.name) },
			Class: "flex-1 h-20 items-center justify-center gap-2 border rounded-xl focus-visible:border-focus " + frame,
			Children: []core.Node{
				box("flex-row items-center gap-2", core.Icon{SVG: item.icon, Class: "size-4 " + ink}, text(item.name, "text-sm font-semibold "+ink)),
				text(item.detail, "text-xs text-text-muted"),
			},
		})
	}
	return row
}

const (
	headerClass = "h-16 justify-center border-b border-border"
	footerClass = "h-14 flex-row items-center border-t border-border"
)

func (c *controller) editorPane(cx *core.Scope) core.Node {
	form := c.editor()
	form.CardStyleFunc = func() core.Style {
		return core.Style{BorderWidth: 1, BorderColor: cx.Palette().Border, Background: cx.Palette().Surface}
	}
	return core.Scroll{Class: "flex-1", Children: []core.Node{form}}
}

func (c *controller) window(cx *core.Scope) core.Node {
	root := box("flex-1 flex-row bg-background border-t border-border", c.sidebar(cx), core.Dynamic(func(*core.Scope) core.Node {
		c.refresh.Get()
		if c.overview.Get() || c.path == "" {
			return c.overviewPane(cx)
		}
		return box("flex-1",
			box(headerClass+" px-6",
				core.Dynamic(func(*core.Scope) core.Node { return c.sessionHeader(cx) })),
			box("flex-1 px-6 py-5 gap-5",
				core.Dynamic(func(*core.Scope) core.Node { c.tab.Get(); c.notice.Get(); return c.flow() }),
				core.Dynamic(c.editorPane)),
			box(footerClass+" px-6 gap-3", core.Text{Class: "flex-1 text-xs text-text-muted", ContentFunc: c.notice.Get},
				button("检测网关", false, c.locked, c.probeGateway), button("还原", false, func() bool { c.notice.Get(); return !c.dirty || c.file.Path == "" }, func() { c.load(c.path) }),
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
