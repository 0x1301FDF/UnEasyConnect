package main

import (
	"encoding/json"
	"strings"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/ui"
	"uneasyconnect/internal/client"
)

func sourceDisplay(s client.ValueSource) (string, string, string) {
	switch {
	case s.Env != "":
		return "env", "环境变量", s.Env
	case s.File != "":
		return "file", "文件", s.File
	case len(s.Command) > 0:
		data, _ := json.Marshal(s.Command)
		return "command", "外部命令", string(data)
	}
	return "literal", "直接填写", ""
}

func (c *controller) sourceButton(label, key string) core.Node {
	return ui.Button{Text: "⋯", Label: label + "来源", TestID: label + "来源", Variant: ui.ButtonGhost, Disabled: c.locked, OnPress: func() {
		c.sourceKey = key
		c.dialog.Set("字段来源 · " + label)
	}}
}

func (c *controller) sourceField(key, label string, value *string, hint string, secret bool) core.Node {
	var field core.Node = c.field(label, value, hint, secret)
	if s, ok := c.file.Sources[key]; ok {
		_, kind, ref := sourceDisplay(s)
		if len(s.Command) > 0 {
			ref = s.Command[0]
		}
		field = ui.FormRow{Title: label, Value: func() string { return kind + " · " + ref }}
	}
	return box("flex-row items-center pr-2", box("flex-1", field), c.sourceButton(label, key))
}

func (c *controller) totpField() core.Node {
	v := &c.file.VPN
	if c.external("vpn.easyconnect.totp_secret") {
		return c.sourceField("vpn.easyconnect.totp_secret", "TOTP 密钥", &v.TOTPSecret, "", true)
	}
	if _, ok := c.file.Sources["vpn.totp_code"]; ok || v.TOTPCode != "" {
		return c.sourceField("vpn.totp_code", "TOTP", &v.TOTPCode, "动态验证码", true)
	}
	return c.sourceField("vpn.totp_secret", "TOTP 密钥", &v.TOTPSecret, "Base32 密钥或 otpauth://totp/ 链接", true)
}

func (c *controller) sourceDialog(cx *core.Scope, panel ui.Dialog, cancel core.Node) core.Node {
	panel.Style.Width = core.Pt(518)
	path, key := c.path, c.sourceKey
	totpRow := panel.Title == "字段来源 · TOTP" || panel.Title == "字段来源 · TOTP 密钥"
	initial, _, raw := sourceDisplay(c.file.Sources[key])
	mode := core.NewSignal(cx, initial)
	warning := core.NewSignal(cx, "")
	draft := map[string]string{initial: raw}
	panel.Children = append(panel.Children, section(choiceRow("来源", mode.Get, func(v string) { warning.Set(""); mode.Set(v) }, nil, "literal", "直接填写", "env", "环境变量", "file", "文件", "command", "外部命令")),
		core.Dynamic(func(scope *core.Scope) core.Node {
			m := mode.Get()
			if m == "literal" {
				return text("移除来源后，可在原输入框中直接填写。", "text-sm text-text-muted")
			}
			if m == "command" {
				field := key
				if totpRow && initial != "command" {
					field = "vpn.totp_code"
				}
				return c.commandEditor(scope, field, draft[m], func(v string) { draft[m] = v; warning.Set("") })
			}
			hint, help := "环境变量名，例如 VPN_PASSWORD", "只填写变量名，连接时读取。"
			if m == "file" {
				hint, help = "文件路径，可相对于配置文件", "读取 UTF-8 文本，去除末尾换行。"
			}
			if totpRow {
				if m == initial && key == "vpn.totp_code" {
					help += " 内容为六位动态验证码。"
				} else {
					help += " 内容为 TOTP 密钥。"
				}
			}
			return box("gap-2", ui.Input{TestID: "来源内容", Label: "来源内容", DefaultValue: draft[m], Placeholder: hint, OnChange: func(v string) { draft[m] = v }}, text(help, "text-sm text-text-muted"))
		}), core.Text{ContentFunc: warning.Get, Class: "text-danger"})
	panel.Footer = []core.Node{cancel, button("应用", true, c.locked, func() {
		if path != c.path || c.locked() {
			return
		}
		m := mode.Get()
		var src client.ValueSource
		switch m {
		case "env":
			src.Env = strings.TrimSpace(draft[m])
		case "file":
			src.File = draft[m]
		case "command":
			if json.Unmarshal([]byte(draft[m]), &src.Command) != nil || len(src.Command) == 0 {
				warning.Set("请填写非空的 JSON 字符串数组")
				return
			}
		}
		if m != "literal" {
			if err := src.Validate(); err != nil {
				warning.Set(err.Error())
				return
			}
		}
		if !client.ValidSourceKey(key) {
			warning.Set("请填写有效的配置字段路径")
			return
		}
		if c.file.Sources == nil {
			c.file.Sources = client.Sources{}
		}
		delete(c.file.Sources, key)
		if totpRow && (m != initial || key == "vpn.easyconnect.totp_secret") {
			key = "vpn.totp_secret"
			if m == "command" && m != initial {
				key = "vpn.totp_code"
			}
		}
		if m != "literal" {
			c.file.Sources[key] = src
			if key == "vpn.totp_secret" || key == "vpn.totp_code" {
				c.file.VPN.TOTPCode, c.file.VPN.TOTPSecret = "", ""
				if key == "vpn.totp_code" {
					delete(c.file.Sources, "vpn.totp_secret")
				} else {
					delete(c.file.Sources, "vpn.totp_code")
				}
				delete(c.file.Sources, "vpn.easyconnect.totp_secret")
				if ec := c.file.VPN.EasyConnect; ec != nil {
					ec.TOTPSecret = ""
				}
			}
		}
		c.dialog.Set("")
		c.changed()
		c.redraw()
	})}
	return panel
}

// YAML-only sources are never resolved by the editor.
func (c *controller) external(keys ...string) bool {
	for _, key := range keys {
		if _, ok := c.file.Sources[key]; ok {
			return true
		}
		for k := range c.file.Sources {
			if strings.HasPrefix(k, key+".") {
				return true
			}
		}
	}
	return false
}

func yamlRow(title string) core.Node {
	return ui.FormRow{Title: title, Detail: "由外部来源提供，请在 YAML 中修改"}
}

func (c *controller) yamlField(key, label string, value *string, hint string) core.Node {
	if c.external(key) {
		return yamlRow(label)
	}
	return c.field(label, value, hint, false)
}
