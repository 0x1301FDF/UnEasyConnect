package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image"
	_ "image/gif"
	_ "image/jpeg"
	_ "image/png"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/nsgo-dev/nsgo/base"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/desktop"
	"github.com/nsgo-dev/nsgo/ui"
	"uneasyconnect/internal/easyconnect"
)

func (c *controller) PromptChallenge(ctx context.Context, path string, ch easyconnect.Challenge) (string, error) {
	label := map[string]string{"cas": "CAS 登录", "oauth2": "HTTPS OAuth2 登录", "captcha": "图形验证码", "click-captcha": "点选验证码", "sms": "短信验证码", "totp": "动态口令", "radius": "RADIUS 口令", "domain": "选择认证域", "device": "解绑可信设备"}[ch.Kind]
	if ch.LoginURL != "" {
		if u, err := url.Parse(ch.LoginURL); err != nil || u.Scheme != "https" || u.User != nil || u.Hostname() == "" {
			return "", errors.New("无效的登录地址")
		}
	}
	if label == "" {
		return "", errors.New("不支持的认证方式")
	}
	selection := ch.Kind == "domain" || ch.Kind == "device"
	if selection && (ch.Required < 1 || ch.Required > len(ch.Choices)) {
		return "", errors.New("无效的选项数量")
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
	var refreshing bool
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
		if ch.LoginURL != "" {
			opts.Width, opts.Height = 520, 356
		}
		if ch.Kind == "click-captcha" {
			opts.Width, opts.Height = 500, 490
			opts.Constraints = desktop.WindowConstraints{MinWidth: opts.Width, MinHeight: opts.Height}
		}
		if selection {
			opts.Width, opts.Height = 550, 420
		}
		win = c.openWindow(opts, func(cx *core.Scope) core.Node {
			var answer string
			stop := context.AfterFunc(ctx, func() { c.app.Post(func() { win.Close() }) })
			cx.Cleanup(func() {
				stop()
				if c.sessions[path] == s && s.state == "等待验证" {
					if answer == "" && !refreshing {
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
			refresh := func() { refreshing = true; win.Close() }
			cx.OnKeyWith("escape", core.KeyOptions{When: core.KeyAlways}, cancel)
			if selection {
				return selectionForm(cx, ch, cancel, func(v string) {
					if ctx.Err() == nil {
						answer = v
					}
					win.Close()
				})
			}
			if ch.Kind == "click-captcha" {
				return clickCaptcha(cx, ch.Image, cfg, cancel, refresh, func(value string) {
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
			if ch.Recipient != "" {
				body.Children = append(body.Children, text("短信接收号码 "+ch.Recipient, "text-sm"))
			}
			field := label
			if ch.LoginURL != "" {
				field = "完整回调地址"
				login, _ := url.Parse(ch.LoginURL)
				body.Children = append(body.Children, text("核对登录站点后复制链接到浏览器。完成认证后，将本次 HTTPS 网关回调地址粘贴到下方。请勿分享回调地址。", "text-sm"), text(login.Host, "text-sm font-semibold"), button("复制登录链接", false, nil, func() { cx.SetClipboard(ch.LoginURL) }))
			}
			body.Children = append(body.Children, ui.FormField{Title: field, Input: base.Input{TestID: field, AutoFocus: true, NoAutoCorrect: true, Masked: ch.Kind != "captcha", OnChange: input.Set, OnSubmit: func(v string) { input.Set(v); submit() }}})
			actions := box("flex-row justify-end gap-2")
			if ch.Kind == "captcha" {
				actions.Children = append(actions.Children, button("换一张", false, nil, refresh))
			}
			actions.Children = append(actions.Children, button("取消", false, nil, cancel), button("验证", true, func() bool { return strings.TrimSpace(input.Get()) == "" }, submit))
			body.Children = append(body.Children, actions)
			return body
		})
	})
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case answer := <-result:
		if refreshing {
			return "", easyconnect.ErrRefreshCaptcha
		}
		if answer == "" {
			return "", context.Canceled
		}
		return answer, nil
	}
}

func selectionForm(cx *core.Scope, ch easyconnect.Challenge, cancel func(), submit func(string)) core.Node {
	title, action := "请选择认证域", "继续登录"
	variant := ui.ButtonPrimary
	if ch.Kind == "device" {
		title = fmt.Sprintf("可信设备已达上限。请选择 %d 台旧设备，确认后将解除绑定。", ch.Required)
		action = "确认解绑"
		variant = ui.ButtonDanger
	}
	selected := core.NewSignalFunc(cx, []int{}, slices.Equal[[]int])
	rows := box("gap-3")
	for i, label := range ch.Choices {
		id := "option-" + strconv.Itoa(i+1)
		checked := func() bool { return slices.Contains(selected.Get(), i) }
		if ch.Kind == "domain" {
			rows.Children = append(rows.Children, ui.Radio{TestID: id, Text: label, Checked: checked, OnChange: func(on bool) {
				if on {
					selected.Set([]int{i})
				}
			}})
		} else {
			rows.Children = append(rows.Children, ui.Checkbox{TestID: id, Text: label, Checked: checked, Disabled: func() bool { return !checked() && len(selected.Get()) >= ch.Required }, OnChange: func(on bool) {
				v := slices.Clone(selected.GetUntracked())
				if on {
					v = append(v, i)
				} else {
					v = slices.DeleteFunc(v, func(n int) bool { return n == i })
				}
				selected.Set(v)
			}})
		}
	}
	confirm := ui.Button{Text: action, Variant: variant, Disabled: func() bool { return len(selected.Get()) != ch.Required }, OnPress: func() {
		var numbers []string
		for _, n := range selected.GetUntracked() {
			numbers = append(numbers, strconv.Itoa(n+1))
		}
		if len(numbers) == ch.Required {
			submit(strings.Join(numbers, ","))
		}
	}}
	return box("flex-1 bg-background p-5 gap-4", text(title, "text-sm"), core.Scroll{Class: "flex-1", Children: []core.Node{rows}}, box("flex-row justify-end gap-2", button("取消", false, nil, cancel), confirm))
}
