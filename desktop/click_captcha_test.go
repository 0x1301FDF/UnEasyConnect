package main

import (
	"bytes"
	"context"
	"image"
	"image/png"
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"uneasyconnect/internal/easyconnect"
)

func TestClickCaptchaWindow(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("uses in-process controller")
	}
	var img bytes.Buffer
	if err := png.Encode(&img, image.NewGray(image.Rect(0, 0, 880, 400))); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var c *controller
	answer := make(chan string, 1)
	app := nsgotest.StartApp(t, func(cx *core.Scope) {
		c = start(cx, dir)
		c.sessions["demo"] = &connection{state: "连接中", cancel: cancel}
		go func() {
			v, err := c.PromptChallenge(ctx, "demo", easyconnect.Challenge{Kind: "click-captcha", Image: img.Bytes()})
			if err != nil {
				t.Error(err)
			}
			answer <- v
		}()
	}, nsgotest.Storage(map[string]string{}), nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
	app.WaitUntil(time.Second, func() bool { return c.sessions["demo"].state == "等待验证" })
	win := app.Surface("title:点选验证码 · demo")
	click := func(x, y core.Points) {
		p := core.Point{X: x, Y: y}
		win.MouseDownAt("id:点选图片", p, core.MouseButtonLeft)
		win.MouseUpAt("id:点选图片", p, core.MouseButtonLeft)
	}
	click(110, 80)
	win.Find("text:1")
	click(150, 90)
	win.Find("text:2")
	win.Press("撤销")
	click(60, 45)
	win.Press("验证")
	app.WaitUntil(time.Second, func() bool { return len(answer) > 0 })
	if got := <-answer; got != "[[220,160],[120,90]]" || ctx.Err() != nil {
		t.Fatalf("answer %q, err %v", got, ctx.Err())
	}
	app.Post(func() { delete(c.sessions, "demo") })
}

func TestSwitchCaptchaWindow(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("uses in-process controller")
	}
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var c *controller
	result := make(chan error, 1)
	app := nsgotest.StartApp(t, func(cx *core.Scope) {
		c = start(cx, dir)
		c.sessions["demo"] = &connection{state: "连接中", cancel: cancel}
		go func() {
			for _, kind := range []string{"click-captcha", "captcha"} {
				_, err := c.PromptChallenge(ctx, "demo", easyconnect.Challenge{Kind: kind, Image: appIcon, CanSwitchCaptcha: true})
				if err != easyconnect.ErrSwitchCaptcha {
					result <- err
					return
				}
			}
			result <- easyconnect.ErrSwitchCaptcha
		}()
	}, nsgotest.Storage(map[string]string{}), nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
	app.WaitUntil(time.Second, func() bool { return c.sessions["demo"].state == "等待验证" })
	app.Surface("title:点选验证码 · demo").Press("改为字符")
	app.WaitUntil(time.Second, func() bool { return c.sessions["demo"].state == "等待验证" })
	app.Surface("title:字符验证码 · demo").Press("改为点选")
	app.WaitUntil(time.Second, func() bool { return len(result) > 0 })
	if err := <-result; err != easyconnect.ErrSwitchCaptcha || ctx.Err() != nil {
		t.Fatal(err, ctx.Err())
	}
	app.Post(func() { delete(c.sessions, "demo") })
}
