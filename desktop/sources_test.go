package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"uneasyconnect/internal/client"
)

func TestFieldSources(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("in-process editor")
	}
	dir := t.TempDir()
	a := nsgotest.StartApp(t, func(cx *core.Scope) { start(cx, dir) }, nsgotest.Storage(map[string]string{}), nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
	w := a.Surface("title:UnEasyConnect")
	w.Press("id:添加配置")
	w.Type("id:配置名称", "demo")
	w.Press("确定")
	w.Type("id:网关地址", "https://vpn.example.com")
	w.Press("id:用户名来源")
	w.Press("环境变量")
	w.Type("id:来源内容", "VPN_USER")
	w.Press("应用")
	w.Press("id:密码来源")
	w.Press("外部命令")
	w.Type("id:来源内容", `["bw","get","password","Company VPN"]`)
	w.Press("应用")
	w.Press("id:TOTP 密钥来源")
	w.Press("外部命令")
	w.Type("id:来源内容", `["bw","get","totp","Company VPN"]`)
	w.Press("应用")
	w.Press("保存配置")
	w.Find("text:配置已保存")
	p := filepath.Join(dir, "demo.yaml")
	f, e := client.OpenProfile(p)
	if e != nil || f.Sources["vpn.username"].Env != "VPN_USER" || len(f.Sources["vpn.password"].Command) != 4 || len(f.Sources["vpn.totp_code"].Command) != 4 {
		t.Fatal(e, f.Sources)
	}
	w.Press("id:密码来源")
	w.Press("直接填写")
	w.Press("应用")
	w.Type("id:密码", "placeholder")
	w.Press("保存配置")
	f, e = client.OpenProfile(p)
	if e != nil || f.VPN.Password != "placeholder" || len(f.Sources) != 2 {
		t.Fatal(e, f.Sources)
	}
}

func TestDesktopReadsSourcesWithoutPrompt(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("in-process editor")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "test.yaml")
	data := `vpn:
  protocol: easyconnect
  server: https://example.invalid
  username: {env: TEST_NAME}
  password: {command: ["missing-program-for-source-test","with spaces"]}
network: {mode: socks, socks_listen: "127.0.0.1:0"}
`
	t.Setenv("TEST_NAME", "hidden-value")
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	var c *controller
	app := nsgotest.StartApp(t, func(cx *core.Scope) { c = start(cx, dir); c.connect(path) }, nsgotest.Storage(map[string]string{}), nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
	app.WaitUntil(3*time.Second, func() bool { return !c.active() })
	if strings.Contains(c.history[path], "hidden-value") || !strings.Contains(c.history[path], "外部命令执行失败") {
		t.Fatal("expected command execution without exposing credentials", c.history[path])
	}
}

func TestProbeReadsSourcesWithoutPrompt(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("in-process editor")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "probe.yaml")
	data := `vpn:
  protocol: easyconnect
  server: {command: ["missing-program-for-source-test"]}
  username: demo
  password: demo
network: {mode: socks, socks_listen: "127.0.0.1:0"}
`
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	app := nsgotest.StartApp(t, func(cx *core.Scope) {
		c := start(cx, dir)
		c.load(path)
		c.overview.Set(false)
	}, nsgotest.Storage(map[string]string{}), nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
	app.Surface("title:UnEasyConnect").Press("检测网关")
	app.Surface("title:网关检测 · probe").WaitFor("text:外部命令执行失败", 3*time.Second)
}
