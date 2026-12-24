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

func TestYAMLOnlySources(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("in-process editor")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "demo.yaml")
	data := `vpn:
  protocol: atrust
  server: {env: VPN_SERVER}
  username: demo
  password: {env: VPN_PASSWORD}
  atrust: {auth_domain: {env: VPN_DOMAIN}}
connection:
  transport: socks5
  proxy_url: {env: VPN_PROXY}
  timeout: {env: VPN_TIMEOUT}
network:
  mode: socks
  socks_listen: {env: VPN_LISTEN}
  hosts: {app.example: {env: APP_IP}, other.example: 10.0.0.1}
  dns: {mode: manual, servers: {env: VPN_DNS}, domains: [corp.example]}
`
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	a := nsgotest.StartApp(t, func(cx *core.Scope) { start(cx, dir) }, nsgotest.Storage(map[string]string{}), nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
	w := a.Surface("title:UnEasyConnect")
	absent := func(ids ...string) {
		t.Helper()
		for _, id := range ids {
			if w.Exists("id:" + id) {
				t.Fatalf("unexpected control %s", id)
			}
		}
	}
	w.Press("配置")
	absent("网关地址来源", "认证域来源", "网关地址", "认证域")
	w.Find("id:用户名来源")
	w.Find("id:密码来源")
	w.Find("id:TOTP 密钥来源")
	w.Press("高级设置")
	absent("其他字段来源", "vpn.password来源", "vpn.server来源")
	w.Press("手机号短信")
	absent("手机号来源")
	w.Press("账号密码")
	w.Type("id:用户名", "1")
	w.Press("本机接入")
	absent("本地监听地址", "本地监听地址来源")
	w.Press("域名解析")
	absent("添加分域后缀", "添加DNS 服务器", "DNS 服务器1")
	w.Press("出站方式")
	absent("代理主机", "连接超时")
	if w.Exists("直连") {
		t.Fatal("external SOCKS5 shown as direct")
	}
	w.Press("保存配置")
	w.Find("text:配置已保存")
	f, e := client.OpenProfile(path)
	if e != nil || f.Connection.Transport != "socks5" || f.VPN.Username != "demo1" || len(f.Sources) != 8 || f.Sources["network.hosts.app.example"].Env != "APP_IP" || f.Network.Hosts["other.example"] != "10.0.0.1" || len(f.Network.DNS.Domains) != 1 {
		t.Fatal("YAML sources lost on save", e)
	}
	for key, env := range map[string]string{"vpn.server": "VPN_SERVER", "vpn.password": "VPN_PASSWORD", "vpn.atrust.auth_domain": "VPN_DOMAIN", "network.socks_listen": "VPN_LISTEN", "connection.timeout": "VPN_TIMEOUT", "connection.proxy_url": "VPN_PROXY", "network.dns.servers": "VPN_DNS"} {
		if f.Sources[key].Env != env {
			t.Error(key)
		}
	}
}

func TestGatewayDrafts(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("in-process editor")
	}
	dir := t.TempDir()
	a := nsgotest.StartApp(t, func(cx *core.Scope) { start(cx, dir) }, nsgotest.Storage(map[string]string{}), nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
	w := a.Surface("title:UnEasyConnect")
	w.Press("id:添加配置")
	w.Type("id:配置名称", "demo")
	w.Press("aTrust")
	w.Press("确定")
	w.Type("id:网关地址", "https://example.invalid")
	w.Type("id:用户名", "demo")
	w.Type("id:密码", "example")
	w.Type("id:认证域", "office")
	id := "00112233445566778899aabbccddeeff"
	w.Type("id:设备 ID", id)
	w.Type("id:TOTP 密钥", "JBSWY3DPEHPK3PXP")
	w.Press("高级设置")
	w.Press("id:忽略网关证书错误")
	for _, label := range []string{"证书", "官方客户端", "浏览器交接"} {
		w.Press(label)
		if w.Enabled("id:忽略网关证书错误") || label != "证书" && w.Exists("id:认证域") {
			t.Fatal(label)
		}
	}
	w.Press("本机接入")
	w.Press("网页应用")
	if w.Exists("域名解析") {
		t.Fatal("web DNS tab")
	}
	w.Press("VPN 网关")
	w.Press("TopSAP")
	w.Type("id:用户名", "top")
	w.Type("id:密码", "pass")
	save := func() client.ProfileFile {
		t.Helper()
		w.Press("保存配置")
		w.Find("text:配置已保存")
		f, err := client.OpenProfile(filepath.Join(dir, "demo.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	if f := save(); f.VPN.ATrust != nil || f.VPN.TOTPSecret != "" || f.Network.Mode != "socks" {
		t.Fatal("inactive protocol in file")
	}
	w.Press("aTrust")
	if f := save(); f.Network.Mode != "web" || f.VPN.ATrust.LoginMethod != "portal" || f.VPN.ATrust.AuthDomain != "" || f.VPN.Password != "" || f.Connection.TLS.Verify != nil && !*f.Connection.TLS.Verify {
		t.Fatal("handoff draft")
	}
	w.Press("常规")
	f := save()
	if f.VPN.Username != "demo" || f.VPN.Password != "example" || f.VPN.ATrust.DeviceID != id || f.VPN.ATrust.AuthDomain != "office" || f.VPN.TOTPSecret != "JBSWY3DPEHPK3PXP" {
		t.Fatal("password draft")
	}
}
