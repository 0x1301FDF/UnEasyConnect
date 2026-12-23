package main

import (
	"context"
	"fmt"

	"github.com/nsgo-dev/nsgo/base"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/desktop"
	"github.com/nsgo-dev/nsgo/ui"
	"uneasyconnect/internal/client"
)

// PromptPassword waits on the connection goroutine. Only the app thread
// owns the window and the form, including cancellation during shutdown.
func (c *controller) PromptPassword(ctx context.Context, path string, req client.PasswordRequest) (string, error) {
	result := make(chan string, 1)
	c.app.Post(func() {
		s := c.sessions[path]
		if s == nil || ctx.Err() != nil || c.quitting {
			result <- ""
			return
		}
		s.state = "等待修改密码"
		c.updateStatus()
		var window *core.Window
		window = c.openWindow(desktop.WindowOptions{Title: "修改密码 · " + c.name(path), Width: 480, Height: 360,
			Constraints: desktop.WindowConstraints{MinWidth: 420, MinHeight: 360}}, func(cx *core.Scope) core.Node {
			var next, confirm, answer string
			message := core.NewSignal(cx, "")
			stop := context.AfterFunc(ctx, func() { c.app.Post(func() { window.Close() }) })
			cx.Cleanup(func() {
				stop()
				if answer == "" && c.sessions[path] == s && s.state == "等待修改密码" {
					c.log(path, "已取消修改密码")
					c.stop(path)
				}
				result <- answer
			})
			cancel := func() { window.Close() }
			cx.OnKeyWith("escape", core.KeyOptions{When: core.KeyAlways}, cancel)
			submit := func() {
				if ctx.Err() != nil {
					cancel()
					return
				}
				if err := req.Validate(next, confirm); err != nil {
					message.Set(err.Error())
					return
				}
				s.state = "正在修改密码"
				c.updateStatus()
				answer = next
				window.Close()
			}
			field := func(label string, value *string, first bool) core.Node {
				input := base.Input{TestID: label, Masked: true, NoAutoCorrect: true, AutoFocus: first, OnChange: func(v string) { *value = v; message.Set("") }}
				if !first {
					input.OnSubmit = func(v string) { confirm = v; submit() }
				}
				return ui.FormField{Title: label, Input: input}
			}
			rules := "新密码不能与原密码相同。"
			if req.MinLength > 0 {
				rules = fmt.Sprintf("请设置至少 %d 个字符的新密码，且不能与原密码相同。", req.MinLength)
			}
			if req.Message != "" {
				rules += "\n" + req.Message
			}
			return box("flex-1 gap-3 bg-background p-5",
				text("网关要求修改密码 · "+req.Username, "font-semibold"),
				core.Scroll{Class: "flex-1", Children: []core.Node{text(rules, "text-sm text-text-muted")}},
				section(field("新密码", &next, true), field("确认新密码", &confirm, false)),
				core.Text{Class: "text-sm text-danger", ContentFunc: message.Get},
				text("修改成功后将更新此配置，并使用新密码重新登录。", "text-sm text-text-muted"),
				box("flex-row justify-end gap-2", button("取消", false, nil, cancel), button("修改并保存", true, nil, submit)))
		})
	})
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case next := <-result:
		if next == "" {
			return "", context.Canceled
		}
		return next, nil
	}
}

func (c *controller) PasswordSaved(path string, file client.ProfileFile, err error) {
	c.app.Post(func() {
		if s := c.sessions[path]; s != nil && s.state == "正在修改密码" {
			s.state = "重新登录中"
			c.updateStatus()
		}
		if err == client.ErrExternalPassword {
			c.log(path, err.Error())
			c.showSessionError(path, "请更新外部密码", err.Error())
			return
		}
		if err != nil {
			const message = "密码已修改，但未能保存到本地。请手动更新配置中的密码。"
			c.log(path, message+err.Error())
			c.showSessionError(path, "新密码未保存", message)
			return
		}
		c.log(path, "密码已修改并保存，正在重新登录")
		if c.path == path && !c.dirty {
			c.file = file
			c.notice.Set("密码已修改并保存")
			c.redraw()
		}
	})
}
