package main

import (
	"context"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/desktop"
	"uneasyconnect/internal/client"
)

func (c *controller) ConfirmCertificate(ctx context.Context, path, message string) bool {
	result := make(chan bool, 1)
	c.app.Post(func() {
		s := c.sessions[path]
		if s == nil || ctx.Err() != nil || c.quitting {
			result <- false
			return
		}
		s.state = "等待确认证书"
		c.updateStatus()
		var win *core.Window
		win = c.openWindow(desktop.WindowOptions{Title: "确认网关证书 · " + c.name(path), Width: 660, Height: 460, Constraints: desktop.WindowConstraints{MinWidth: 480, MinHeight: 320}}, func(cx *core.Scope) core.Node {
			accepted := false
			stop := context.AfterFunc(ctx, func() { c.app.Post(func() { win.Close() }) })
			cx.Cleanup(func() {
				stop()
				if c.sessions[path] == s && s.state == "等待确认证书" {
					if !accepted {
						c.stop(path)
					} else {
						s.state = "连接中"
						c.updateStatus()
					}
				}
				result <- accepted
			})
			cancel := func() { win.Close() }
			cx.OnKeyWith("escape", core.KeyOptions{When: core.KeyAlways}, cancel)
			return box("flex-1 bg-background p-5 gap-4",
				text("请核对证书指纹", "text-lg font-semibold"),
				core.Scroll{Class: "flex-1", Children: []core.Node{core.Text{Content: message, Class: "text-sm", Selectable: core.SelectableOn}}},
				box("flex-row justify-end gap-2", button("取消连接", false, nil, cancel), button("加入白名单并重试", true, nil, func() { accepted = ctx.Err() == nil; win.Close() })))
		})
	})
	select {
	case <-ctx.Done():
		return false
	case accepted := <-result:
		return accepted
	}
}

func (c *controller) CertificateSaved(path string, file client.ProfileFile) {
	c.app.Post(func() {
		c.log(path, "证书指纹已加入白名单，正在重新连接")
		if c.path == path && !c.dirty {
			c.file = file
			c.resetRules()
			c.notice.Set("已更新证书白名单")
			c.redraw()
		}
	})
}
