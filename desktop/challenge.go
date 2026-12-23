package main

import (
	"bytes"
	"context"
	"errors"
	"image"
	_ "image/gif"
	_ "image/jpeg"
	_ "image/png"
	"strings"

	"github.com/nsgo-dev/nsgo/base"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/desktop"
	"github.com/nsgo-dev/nsgo/ui"
	"uneasyconnect/internal/easyconnect"
)

func (c *controller) PromptChallenge(ctx context.Context, path string, ch easyconnect.Challenge) (string, error) {
	label := map[string]string{"captcha": "图形验证码", "click-captcha": "点选验证码", "sms": "短信验证码", "totp": "动态口令"}[ch.Kind]
	if label == "" {
		return "", errors.New("不支持的认证方式")
	}
	var cfg image.Config
	if ch.Kind == "captcha" || ch.Kind == "click-captcha" {
		var err error
		cfg, _, err = image.DecodeConfig(bytes.NewReader(ch.Image))
		if err != nil || cfg.Width < 1 || cfg.Height < 1 || cfg.Width > 2048 || cfg.Height > 2048 {
			return "", errors.New("验证码图片无效或尺寸过大")
		}
	}
	result := make(chan string, 1)
	c.app.Post(func() {
		s := c.sessions[path]
		if s == nil || ctx.Err() != nil || c.quitting {
			result <- ""
			return
		}
		previous := s.state
		s.state = "等待验证"
		c.updateStatus()
		var win *core.Window
		opts := desktop.WindowOptions{Title: label + " · " + c.name(path), Width: 440, Height: 300, Constraints: desktop.WindowConstraints{MinWidth: 380, MinHeight: 300}}
		if ch.Kind == "click-captcha" {
			opts.Width, opts.Height = 500, 490
			opts.Constraints = desktop.WindowConstraints{MinWidth: opts.Width, MinHeight: opts.Height}
		}
		win = c.openWindow(opts, func(cx *core.Scope) core.Node {
			var answer string
			stop := context.AfterFunc(ctx, func() { c.app.Post(func() { win.Close() }) })
			cx.Cleanup(func() {
				stop()
				if c.sessions[path] == s && s.state == "等待验证" {
					if answer == "" {
						c.log(path, "已取消"+label)
						c.stop(path)
					} else {
						s.state = previous
						c.updateStatus()
					}
				}
				result <- answer
			})
			cancel := func() { win.Close() }
			cx.OnKeyWith("escape", core.KeyOptions{When: core.KeyAlways}, cancel)
			if ch.Kind == "click-captcha" {
				return clickCaptcha(cx, ch.Image, cfg, cancel, func(value string) {
					if ctx.Err() == nil {
						answer = value
					}
					win.Close()
				})
			}
			body := box("flex-1 bg-background p-5 gap-4 justify-center")
			input := core.NewSignal(cx, "")
			submit := func() {
				if ctx.Err() != nil {
					cancel()
					return
				}
				answer = strings.TrimSpace(input.GetUntracked())
				if answer != "" {
					win.Close()
				}
			}
			if ch.Kind == "captcha" {
				body.Children = append(body.Children, core.Image{Class: "h-20 w-full", Source: core.ImageSource{Data: ch.Image}, ResizeMode: core.Contain})
			}
			body.Children = append(body.Children, ui.FormField{Title: label, Input: base.Input{TestID: label, AutoFocus: true, NoAutoCorrect: true, Masked: ch.Kind != "captcha", OnChange: input.Set, OnSubmit: func(v string) { input.Set(v); submit() }}})
			body.Children = append(body.Children, box("flex-row justify-end gap-2", button("取消", false, nil, cancel), button("验证", true, func() bool { return strings.TrimSpace(input.Get()) == "" }, submit)))
			return body
		})
	})
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case answer := <-result:
		if answer == "" {
			return "", context.Canceled
		}
		return answer, nil
	}
}
