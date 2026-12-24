package main

import (
	"maps"
	"slices"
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
	c.editorRevision++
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
		if current == &c.file.VPN.Protocol {
			c.switchProtocol(value)
		} else {
			*current = value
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

func (c *controller) gateway(cx *core.Scope) ui.FormSection {
	v := &c.file.VPN
	protocol := c.choices("VPN 类型", &v.Protocol, "easyconnect", "EasyConnect", "atrust", "aTrust", "topsec", "TopSAP")
	if c.external("vpn.protocol") {
		protocol = yamlRow("VPN 类型")
	}
	form := section(protocol,
		c.yamlField("vpn.server", "网关地址", &v.Server, "https://vpn.example.com"))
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
			c.switchMethod(method, next)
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
		if c.external("vpn.atrust.login_method") {
			form.Children = append(form.Children, yamlRow("登录方式"))
		} else {
			form.Children = append(form.Children,
				choiceRow("登录类别", func() string { return category }, setMethod, c.locked, categories...),
				choiceRow("登录方式", func() string { return method }, setMethod, c.locked, methods...))
		}
	}
	switch {
	case v.Protocol == "atrust" && v.ATrust.LoginMethod == "sms":
		form.Children = append(form.Children, c.yamlField("vpn.username", "手机号", &v.Username, "手机号或区号-手机号"))
	case v.Protocol == "atrust" && v.ATrust.LoginMethod == "qrcode":
		form.Children = append(form.Children, gatewayHint("用手机扫码并确认，客户端会自动继续登录。"))
	case v.Protocol == "atrust" && v.ATrust.LoginMethod == "cert":
		form.Children = append(form.Children, gatewayHint("请在高级设置中填写证书及私钥路径。"))
	case v.Protocol == "atrust" && (v.ATrust.LoginMethod == "one_key" || v.ATrust.LoginMethod == "portal"):
		form.Children = append(form.Children, gatewayHint("需要本机官方客户端使用同一网关。确认后通过本机服务交接登录状态。"))
	case v.Protocol == "atrust" && v.ATrust.ScanLogin():
		form.Children = append(form.Children, gatewayHint("连接时在本机浏览器扫码，确认后自动继续。自定义登录页按提示粘贴回调地址。"))
	case v.Protocol == "atrust" && v.ATrust.BrowserLogin():
		form.Children = append(form.Children, gatewayHint("连接时在浏览器完成认证，再粘贴网关回调地址。"))
	default:
		form.Children = append(form.Children, c.sourceField("vpn.username", "用户名", &v.Username, "VPN 账号", false), c.sourceField("vpn.password", "密码", &v.Password, "输入密码", true))
	}
	if v.Protocol == "easyconnect" || v.Protocol == "atrust" {
		form.Children = append(form.Children, c.totpField())
	}
	switch v.Protocol {
	case "easyconnect":
		if v.EasyConnect == nil {
			v.EasyConnect = &client.EasyConnectOptions{}
		}
	case "atrust":

		if !c.handoff() {
			form.Children = append(form.Children, c.yamlField("vpn.atrust.auth_domain", "认证域", &v.ATrust.AuthDomain, "留空自动获取，多域时登录选择"))
		}
		form.Children = append(form.Children, c.yamlField("vpn.atrust.device_id", "设备 ID", &v.ATrust.DeviceID, "留空自动生成并复用"))
	case "topsec":
		if v.Topsec == nil {
			v.Topsec = &client.TopsecOptions{}
		}
		form.Children = append(form.Children, c.yamlField("vpn.topsec.device_id", "设备 ID", &v.Topsec.DeviceID, "留空自动生成并复用"))
	}
	switch {
	case v.Protocol == "atrust" && v.ATrust.LoginMethod == "sms":
		form.Children = append(form.Children, gatewayHint("手机号登录需要手动输入短信验证码，断线后请手动连接。"))
	case v.Protocol == "atrust" && (v.ATrust.BrowserLogin() || v.ATrust.LoginMethod == "cert" || v.ATrust.LoginMethod == "qrcode"):
		form.Children = append(form.Children, gatewayHint("断线后请手动重新连接。"))
	case c.external("connection.reconnect"):
		form.Children = append(form.Children, yamlRow("断线后自动重连"))
	default:
		conn := &c.file.Connection
		reconnect := core.NewSignal(cx, conn.Reconnect == nil || *conn.Reconnect)
		form.Children = append(form.Children, ui.FormRow{Title: "断线后自动重连", Control: ui.Switch{
			Label: "自动重连", TestID: "自动重连", Disabled: c.locked,
			Checked:  reconnect.Get,
			OnChange: func(on bool) { conn.Reconnect = &on; reconnect.Set(on); c.changed() },
		}})
	}

	// Collapsible insets both the trigger and content by 2 pt. Match the 12 pt form inset.
	advanced := c.gatewayAdvanced(cx)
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

func (c *controller) gatewayAdvanced(cx *core.Scope) ui.FormSection {
	v := &c.file.VPN
	form := section()
	tls := &c.file.Connection.TLS
	ignored := core.NewSignal(cx, !c.verificationRequired() && tls.Verify != nil && !*tls.Verify)
	ignoreErrors := ignored.Get
	pins := c.list("网关证书指纹")
	pins.disabled = func() bool { return c.locked() || ignoreErrors() }
	pins.onEdit = func() {
		tls.Fingerprint = strings.Join(splitList(strings.Join(c.rulesDraft.pins, ",")), ",")
		c.pinChanged.Set(c.pinChanged.GetUntracked() + 1)
	}
	pinned := func() bool {
		c.pinChanged.Get()
		return tls.Fingerprint != "" || c.external("connection.tls.fingerprint")
	}
	ca := c.field("CA 证书路径", &tls.CA, "可选，PEM 文件", false)
	ca.Input.Disabled = func() bool { return c.locked() || ignoreErrors() || pinned() }
	warning := func() string {
		if c.verificationRequired() {
			return "当前登录方式必须验证网关身份。"
		}
		if ignoreErrors() && c.suspendedFingerprint != "" {
			return "开启后无法验证网关身份，保存配置将移除已填指纹。"
		}
		return "开启后无法验证网关身份，建议优先配置 CA 证书。"
	}
	if c.external("connection.tls.verify") {
		form.Children = append(form.Children, yamlRow("网关证书验证"))
	} else {
		form.Children = append(form.Children,
			ui.FormRow{Title: "忽略网关证书错误", DetailFunc: warning, Control: ui.Switch{
				Label: "忽略网关证书错误", TestID: "忽略网关证书错误", Disabled: func() bool { return c.locked() || c.verificationRequired() || c.external("connection.tls.fingerprint") },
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
					ignored.Set(ignore)
					c.changed()
				},
			}},
		)
	}
	if c.external("connection.tls.fingerprint") {
		form.Children = append(form.Children, yamlRow("网关证书指纹"))
	} else {
		pins.rows(&form, "SHA-256 指纹，64 位十六进制字符", &c.rulesDraft.pins, true)
		form.Children = append(form.Children, gatewayHint("填写后仅核对证书指纹，跳过 CA、有效期和域名检查。请通过可信渠道确认指纹。"))
	}
	if c.external("connection.tls.ca") {
		form.Children = append(form.Children, yamlRow("CA 证书路径"))
	} else {
		form.Children = append(form.Children, certificateField(ca, ""))
	}
	if v.ATrust != nil {
		if _, ok := c.file.Sources["vpn.atrust.tunnel_fingerprints"]; ok {
			form.Children = append(form.Children, yamlRow("隧道指纹"))
		}
		for _, address := range slices.Sorted(maps.Keys(v.ATrust.TunnelFingerprints)) {
			values := splitList(v.ATrust.TunnelFingerprints[address])
			title := "隧道指纹 · " + address
			if c.external("vpn.atrust.tunnel_fingerprints." + address) {
				form.Children = append(form.Children, yamlRow(title))
				continue
			}
			form.Children = append(form.Children, ui.FormRow{Title: title})
			for i, pin := range values {
				remove := func() {
					remain := slices.Delete(values, i, i+1)
					if len(remain) == 0 {
						delete(v.ATrust.TunnelFingerprints, address)
					} else {
						v.ATrust.TunnelFingerprints[address] = strings.Join(remain, ", ")
					}
					c.changed()
					c.redraw()
				}
				form.Children = append(form.Children, box("px-3 py-2 flex-row items-center gap-2", core.Text{Content: pin, Selectable: core.SelectableOn, Class: "flex-1 font-mono text-xs"}, ui.Button{Label: "移除" + title, Icon: lucide.Minus, Variant: ui.ButtonGhost, Disabled: c.locked, OnPress: remove}))
			}
		}
		if c.external("vpn.atrust.captcha_type") {
			form.Children = append(form.Children, yamlRow("图片验证码"))
		} else {
			captcha := &v.ATrust.CaptchaType
			form.Children = append(form.Children, choiceRow("图片验证码", func() string {
				if *captcha == "" {
					return "auto"
				}
				return *captcha
			}, func(mode string) { *captcha = mode; c.changed(); c.redraw() }, c.locked, "auto", "自动", "text", "字符", "click", "点选"))
		}
		cert := &v.ATrust.Certificate
		form.Children = append(form.Children, c.yamlField("vpn.atrust.client_certificate.cert", "客户端证书", &cert.Cert, "PEM 文件"), c.yamlField("vpn.atrust.client_certificate.key", "证书私钥", &cert.Key, "与证书同时填写"))
	}
	if v.EasyConnect != nil {
		ec := v.EasyConnect
		cert := &ec.Certificate
		form.Children = append(form.Children, c.yamlField("vpn.easyconnect.client_certificate.cert", "客户端证书", &cert.Cert, "可选，PEM 文件"), c.yamlField("vpn.easyconnect.client_certificate.key", "证书私钥", &cert.Key, "与证书同时填写"))
		manual := core.NewSignal(cx, ec.HID != nil)
		form.Children = append(form.Children, ui.FormRow{Title: "手动指定硬件特征码", Detail: "默认自动采集本机设备信息。", Control: ui.Switch{
			Label: "手动指定硬件特征码", TestID: "手动指定硬件特征码", Disabled: func() bool { return c.locked() || c.external("vpn.easyconnect.hid") }, Checked: manual.Get,
			OnChange: func(on bool) {
				if on {
					ec.HID = &client.EasyConnectHIDOptions{}
				} else {
					ec.HID = nil
				}
				manual.Set(on)
				c.changed()
			},
		}}, core.Show{When: manual.Get, Then: func(*core.Scope) core.Node {
			hid := ec.HID
			return core.Group{
				c.yamlField("vpn.easyconnect.hid.id", "硬件特征码", &hid.ID, "1 至 5 组 32 位十六进制字符，连续填写"),
				c.yamlField("vpn.easyconnect.hid.mac", "MAC 地址", &hid.MAC, "可选，如 02:00:00:00:00:01"),
				c.yamlField("vpn.easyconnect.hid.hostname", "主机名", &hid.HostName, "可选，填写原文"),
			}
		}})
	}
	return form
}

func (c *controller) editor(cx *core.Scope) ui.FormSection {
	n := &c.file.Network
	switch c.tab.Get() {
	case "本机接入":
		modes := []string{"socks", "SOCKS5", "tun", "系统 TUN"}
		if c.file.VPN.Protocol == "atrust" {
			modes = append(modes, "web", "网页应用")
		}
		if c.external("network.mode") {
			return section(yamlRow("接入模式"))
		}
		form := section(c.choices("接入模式", &n.Mode, modes...))
		if n.Mode == "web" {
			form.Footer = "仅保持网页应用会话，不创建隧道。浏览器可能需要单独登录。"
			return form
		}
		if n.Mode == "socks" {
			if n.SocksListen == "" && !c.external("network.socks_listen") {
				n.SocksListen = "127.0.0.1:1081"
			}
			form.Children = append(form.Children, c.yamlField("network.socks_listen", "本地监听地址", &n.SocksListen, "127.0.0.1:1081"))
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
	return c.gateway(cx)
}

func protocolName(protocol string) string {
	return map[string]string{"easyconnect": "EasyConnect", "atrust": "aTrust", "topsec": "TopSAP"}[protocol]
}

func (c *controller) flow() core.Node {
	n := &c.file.Network
	mode, rules, summary := "SOCKS5", "域名解析", "DNS 与映射"
	if n.Mode == "web" {
		mode = "网页应用"
	}
	if n.Mode == "tun" {
		mode, rules, summary = "系统 TUN", "分流规则", "网关下发"
		if n.Routes.Mode == "global" {
			summary = "全局代理"
		} else if n.Routes.Mode == "manual" {
			summary = "自定义路由"
		}
	}
	protocol := protocolName(c.file.VPN.Protocol)
	out := "直连"
	if c.external("network.mode") {
		mode = "外部来源"
	}
	if c.external("vpn.protocol") {
		protocol = "外部来源"
	}
	if c.external("network.tun_routes.mode") && n.Mode == "tun" {
		summary = "外部来源"
	}
	if c.external("connection.transport", "connection.use_proxy") || c.external("connection.proxy_url") && c.proxy.mode != "socks5" {
		out = "外部来源"
	} else if c.proxy.mode == "socks5" {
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
		if i == 1 && n.Mode == "web" {
			continue
		}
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
	headerClass = "h-13 justify-center border-b border-border"
	footerClass = "h-12 flex-row items-center border-t border-border"
)

func (c *controller) editorPane(cx *core.Scope) core.Node {
	c.refresh.Get()
	form := c.editor(cx)
	form.CardStyleFunc = func() core.Style {
		return core.Style{BorderWidth: 1, BorderColor: cx.Palette().Border, Background: cx.Palette().Surface}
	}
	return form
}

func (c *controller) window(cx *core.Scope) core.Node {
	// Keep the scroll view mounted while the current profile and tab stay selected.
	selected := core.NewMemo(cx, func() string { c.refresh.Get(); return c.path })
	root := box("flex-1 flex-row bg-background border-t border-border", c.sidebar(cx), core.Dynamic(func(*core.Scope) core.Node {
		if c.overview.Get() || selected.Get() == "" {
			c.refresh.Get()
			return c.overviewPane(cx)
		}
		return box("flex-1",
			box(headerClass+" px-6",
				core.Dynamic(func(*core.Scope) core.Node { c.refresh.Get(); return c.sessionHeader(cx) })),
			box("flex-1 px-6 py-5 gap-5",
				core.Dynamic(func(*core.Scope) core.Node { c.tab.Get(); c.refresh.Get(); return c.flow() }),
				core.Dynamic(func(*core.Scope) core.Node {
					c.tab.Get()
					return core.Scroll{TestID: "配置滚动区", Class: "flex-1", Children: []core.Node{core.Dynamic(c.editorPane)}}
				})),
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
