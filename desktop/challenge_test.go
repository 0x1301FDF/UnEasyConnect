package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
	"uneasyconnect/internal/client"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"uneasyconnect/internal/easyconnect"
)

func TestInvalidCaptcha(t *testing.T) {
	var c controller
	if _, err := c.PromptChallenge(t.Context(), "demo", easyconnect.Challenge{Kind: "captcha", Image: []byte("not an image")}); err == nil {
		t.Fatal("invalid captcha accepted")
	}
}

func TestChallengeWindow(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("uses in-process controller")
	}
	for _, tc := range []struct{ kind, label, want string }{
		{"captcha", "图形验证码", "Ab12"}, {"sms", "短信验证码", "123456"}, {"totp", "动态口令", "654321"}, {"sms", "短信验证码", ""},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			dir := t.TempDir()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var c *controller
			answer := make(chan string, 1)
			app := nsgotest.StartApp(t, func(cx *core.Scope) {
				c = start(cx, dir)
				c.sessions["demo"] = &connection{state: "连接中", cancel: cancel}
				go func() {
					v, _ := c.PromptChallenge(ctx, "demo", easyconnect.Challenge{Kind: tc.kind, Image: appIcon})
					answer <- v
				}()
			}, nsgotest.Storage(map[string]string{}), nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
			app.WaitUntil(time.Second, func() bool { return c.sessions["demo"].state == "等待验证" })
			win := app.Surface("title:" + tc.label + " · demo")
			if tc.want == "" {
				win.Close()
			} else {
				win.Type("id:"+tc.label, tc.want)
				win.Press("验证")
			}
			app.WaitUntil(time.Second, func() bool { return len(answer) > 0 })
			if <-answer != tc.want || (ctx.Err() != nil) != (tc.want == "") {
				t.Fatal("unexpected challenge outcome")
			}
			app.Post(func() { delete(c.sessions, "demo") })
		})
	}
}

func TestATrustTOTPSettings(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("uses in-process editor")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "demo.yaml")
	data := `vpn: {protocol: atrust, server: 'https://vpn.example.com', username: demo, password: secret}
network: {mode: socks, socks_listen: '127.0.0.1:0'}
`
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	app := nsgotest.StartApp(t, func(cx *core.Scope) { start(cx, dir) }, nsgotest.Storage(map[string]string{}), nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
	w := app.Surface("title:UnEasyConnect")
	w.Press("配置")
	w.Type("id:TOTP 密钥", "JBSWY3DPEHPK3PXP")
	w.Type("id:认证域", "test")
	w.Press("保存配置")
	w.Find("text:配置已保存")
	f, err := client.OpenProfile(path)
	if err != nil || f.VPN.TOTPSecret != "JBSWY3DPEHPK3PXP" || f.VPN.ATrust == nil || f.VPN.ATrust.AuthDomain != "test" {
		t.Fatal("aTrust settings not saved", err)
	}
}
