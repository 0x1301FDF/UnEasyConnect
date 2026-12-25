package main

import (
	"context"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/icons/lucide"
	"github.com/nsgo-dev/nsgo/ui"
)

// Trusting a device is an explicit gateway change, never a login side effect.
func (c *controller) deviceTrust(cx *core.Scope, path string, s *connection) core.Node {
	return core.Dynamic(func(cx *core.Scope) core.Node {
		if s.trust == nil {
			return nil
		}
		status := s.trust.Get()
		if s.state != "已连接" || status == "" {
			return nil
		}
		colors := ui.ColorsOf(cx)
		if status == "trusted" {
			return box("px-4 pb-2 flex-row items-center gap-1.5",
				ui.Icon(lucide.ShieldCheck, 13, colors.Up),
				text("当前设备已受信任", "text-xs text-text-muted"))
		}
		label, description := "信任当前设备", "可将此配置使用的设备 ID 加入当前账号的可信设备。是否允许及是否免除二次验证由网关策略决定。"
		if status == "pending" {
			label = "正在提交…"
		}
		return box("px-4 pb-2 flex-row items-center gap-2",
			ui.Icon(lucide.Shield, 13, colors.Warn),
			text(description, "flex-1 min-w-0 text-xs text-text-muted"),
			button(label, false, func() bool { return status == "pending" }, func() {
				c.profileDialog(path, "信任当前设备")
			}))
	})
}

func (c *controller) trustCurrentDevice(path string, s *connection) {
	if s == nil || c.sessions[path] != s || s.trust == nil {
		return
	}
	c.log(path, "正在提交当前设备信任请求")
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		err := c.manager.TrustDevice(ctx, path)
		c.app.Post(func() {
			if c.sessions[path] != s || s.state != "已连接" || s.trust == nil {
				return
			}
			if err != nil {
				s.trust.Set("untrusted")
				c.log(path, "信任当前设备失败："+err.Error())
				c.notice.Set("信任当前设备失败，请查看会话日志")
				return
			}
			c.log(path, "当前设备信任操作已完成")
		})
	}()
}
