package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"uneasyconnect/internal/client"
)

func TestMain(m *testing.M) { nsgotest.Main(m) }

func TestTraySettings(t *testing.T) {
	opts := []nsgotest.Option{nsgotest.Storage(map[string]string{})}
	if nsgotest.Target() == "" {
		opts = append(opts, nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
	}
	dir := t.TempDir()
	app := nsgotest.StartApp(t, func(cx *core.Scope) { start(cx, dir) }, opts...)
	window := app.Surface("title:UnEasyConnect")
	window.Press("id:添加配置")
	window.Type("id:配置名称", "sample")
	window.Press("确定")
	path := filepath.Join(dir, "sample.yaml")
	window.Type("id:网关地址", "https://vpn.example.com")
	window.Type("id:用户名", "demo")
	window.Type("id:密码", "example")
	window.Press("保存配置")
	window.Find("text:配置已保存")
	saved, err := client.OpenProfile(path)
	if err != nil || saved.VPN.Username != "demo" || saved.VPN.Password != "example" {
		t.Fatal("saved profile did not round-trip", err)
	}
	if nsgotest.Target() != "" {
		window.Screenshot("gateway")
	}
	if verify := saved.Connection.TLS.Verify; verify != nil && !*verify {
		t.Fatal("new profiles must verify gateway certificates")
	}
	window.Type("id:CA 证书路径", "office.pem")
	for _, wantVerify := range []bool{false, true} {
		window.Press("id:忽略网关证书错误")
		if window.Enabled("id:CA 证书路径") != wantVerify {
			t.Fatalf("expected CA field enabled = %t", wantVerify)
		}
		if !window.Enabled("id:客户端证书") || !window.Enabled("id:证书私钥") {
			t.Fatal("gateway verification must not disable client authentication")
		}
		window.Press("保存配置")
		saved, err = client.OpenProfile(path)
		if err != nil {
			t.Fatal(err)
		}
		if saved.Connection.TLS.CA != "office.pem" {
			t.Fatal("gateway verification toggle lost CA path")
		}
		if verify := saved.Connection.TLS.Verify; verify == nil || *verify != wantVerify {
			t.Fatalf("expected gateway certificate verification = %t", wantVerify)
		}
	}
	window.Press("id:更多操作")
	app.ChoosePopup("重命名…")
	window.Clear("id:配置名称")
	window.Type("id:配置名称", "office")
	window.Press("确定")
	window.Press("office")
	window.Press("aTrust")
	window.Find("text:认证域")
	window.Press("本机接入")
	window.Find("text:本地监听地址")
	window.Press("系统 TUN")
	window.Find("text:连接时按系统提示临时授权。最后一个 TUN 连接断开后，辅助进程自动退出。")
	window.Press("分流规则")
	window.Find("text:路由模式")
	window.Press("出站方式")
	window.Find("text:秒")
	window.Clear("id:连接超时")
	window.Type("id:连接超时", "30")
	window.Press("SOCKS5 代理")
	window.Type("id:代理主机", "127.0.0.1")
	window.Type("id:代理用户名", "demo")
	window.Type("id:代理密码", "p@ss")
	window.Press("保存配置")
	window.Find("text:配置已保存")
	saved, err = client.OpenProfile(path)
	if err != nil || saved.Connection.Timeout != "30s" || !saved.Connection.UseProxy || saved.Connection.ProxyURL != "socks5h://demo:p%40ss@127.0.0.1:1080" {
		t.Fatal("proxy fields did not round-trip", err)
	}
	if nsgotest.Target() != "" {
		window.Screenshot("outbound")
	}
	window.Press("SSH 隧道")
	window.Type("id:SSH 主机", "exit-test")
	window.Type("id:SSH 配置文件", "~/.ssh/config")
	window.Press("保存配置")
	saved, err = client.OpenProfile(path)
	if err != nil || saved.Connection.Transport != "ssh" || saved.Connection.SSH.Host != "exit-test" || saved.Connection.SSH.ConfigFile != "~/.ssh/config" || saved.Connection.UseProxy || saved.Connection.ProxyURL != "" {
		t.Fatal("ssh profile", err)
	}
	window.Press("直连")
	window.Press("保存配置")
	saved, err = client.OpenProfile(path)
	if err != nil || saved.Connection.UseProxy || saved.Connection.ProxyURL != "" {
		t.Fatal("direct mode retained proxy", err)
	}
	window.Press("VPN 网关")
	window.Find("text:连接")
	for _, label := range []string{"内网资源", "未连接", "断开连接"} {
		if window.Exists("text:" + label) {
			t.Fatalf("配置窗口不应显示 %q", label)
		}
	}
	if !window.Close() {
		t.Fatal("window did not close")
	}
	app.ClickTray("index:0", core.MouseButtonRight)
	app.ChoosePopup("会话日志…")
	logs := app.Surface("title:会话日志")
	logs.Find("text:暂无会话记录")
	logs.Close()
	app.ClickTray("index:0", core.MouseButtonRight)
	app.ChoosePopup("管理配置…")
	app.Surface("title:UnEasyConnect").Find("text:保存配置")
}

func TestDeleteRunningProfile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "office.yaml")
	data := []byte("vpn: {protocol: easyconnect, server: 'https://vpn.example.com', username: demo, password: demo}\nnetwork: {mode: socks, socks_listen: '127.0.0.1:1081'}\n")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	var c *controller
	opts := []nsgotest.Option{nsgotest.Storage(map[string]string{})}
	if nsgotest.Target() == "" {
		opts = append(opts, nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
	}
	app := nsgotest.StartApp(t, func(cx *core.Scope) {
		c = start(cx, dir)
		c.open()
	}, opts...)
	w := app.Surface("title:UnEasyConnect")
	for _, failure := range []error{errors.New("cleanup failed"), nil} {
		ctx, cancel := context.WithCancel(context.Background())
		app.Post(func() { c.sessions[path] = &connection{cancel: cancel, state: "已连接"}; c.updateStatus() })
		app.WaitUntil(time.Second, func() bool { return c.status.Get() == "已连接 1 个 VPN" })
		w.Press("id:删除配置")
		w.Press("取消")
		if ctx.Err() != nil {
			t.Fatal("cancel stopped the session")
		}
		w.Press("id:删除配置")
		w.Press("断开并删除")
		if ctx.Err() == nil {
			t.Fatal("session still running")
		}
		if _, err := os.Stat(path); err != nil {
			t.Fatal("deleted before cleanup", err)
		}
		app.Post(func() { c.finished(path, failure) })
		app.WaitUntil(time.Second, func() bool { return !c.active() })
		_, err := os.Stat(path)
		if failure != nil && err != nil {
			t.Fatal("deleted on failed cleanup", err)
		}
		if failure == nil && !os.IsNotExist(err) {
			t.Fatal("file still exists after successful cleanup")
		}
	}
}

func TestProxyForm(t *testing.T) {
	for _, raw := range []string{"", "socks5://proxy.example:1080", "socks5h://user%40org:a%3Ab%23c@[::1]:8888"} {
		p := readProxy(raw)
		value, err := p.encode()
		if err != nil || value != raw {
			t.Errorf("proxy round-trip failed for scheme %s: %v", p.scheme, err)
		}
	}
	for _, raw := range []string{"socks5://proxy.example:0", "socks5://proxy.example:65536", "socks5://user@proxy.example:1234", "socks5://proxy.example:1080/path"} {
		if _, err := readProxy(raw).encode(); err == nil {
			t.Error("accepted malformed proxy")
		}
	}
}

func TestTimeoutSeconds(t *testing.T) {
	for raw, want := range map[string]string{"": "15", "15s": "15", "500ms": "0.5", "1m": "60", "1m0.25s": "60.25", "1ns": "0.000000001"} {
		if got := timeoutSeconds(raw); got != want {
			t.Errorf("%q: got %s, want %s", raw, got, want)
		}
	}
}

func TestIndependentConnections(t *testing.T) {
	dir := t.TempDir()
	a, b := filepath.Join(dir, "first.yaml"), filepath.Join(dir, "second.yaml")
	for _, path := range []string{a, b} {
		if err := os.WriteFile(path, []byte("vpn: {protocol: easyconnect, server: 'https://vpn.example.com', username: demo, password: demo}\nnetwork: {mode: socks, socks_listen: '127.0.0.1:0'}\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	opts := []nsgotest.Option{nsgotest.Storage(map[string]string{})}
	if nsgotest.Target() == "" {
		opts = append(opts, nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
	}
	first, cancel1 := context.WithCancel(t.Context())
	second, cancel2 := context.WithCancel(t.Context())
	defer cancel1()
	defer cancel2()
	var c *controller
	app := nsgotest.StartApp(t, func(cx *core.Scope) {
		c = start(cx, dir)
		done := make(chan struct{})
		close(done)
		c.sessions[a] = &connection{state: "已连接", wasReady: true, listen: "127.0.0.1:51234", cancel: cancel1, done: done}
		c.sessions[b] = &connection{state: "已连接", wasReady: true, listen: "127.0.0.1:51235", cancel: cancel2, done: done}
		c.updateStatus()
		c.log(a, "first session")
		c.log(b, "second session")
		c.open()
	}, opts...)
	w := app.Surface("title:UnEasyConnect")
	w.Find("text:127.0.0.1:51234 · 复制")
	if nsgotest.Target() != "" {
		w.Screenshot("multi")
	}
	w.Press("second")
	w.Find("text:127.0.0.1:51235 · 复制")
	w.Press("断开连接")
	app.WaitUntil(time.Second, func() bool { return second.Err() != nil })
	if first.Err() != nil {
		t.Fatal("stopped unrelated connection")
	}
	// Request deletion while disconnection is already in progress. The
	// remaining connected count stays at one, even if cleanup fails.
	w.Press("id:删除配置")
	w.Press("断开并删除")
	app.WaitUntil(time.Second, func() bool { return c.pendingDelete == b })
	app.Post(func() { c.finished(b, errors.New("cleanup failed")) })
	app.WaitUntil(time.Second, func() bool { return c.status.Get() == "已连接 1 个 VPN" && !c.locked() })
	w.Press("id:删除配置")
	w.Press("取消")
	app.ClickTray("index:0", core.MouseButtonRight)
	app.ChoosePopup("全部断开")
	app.WaitUntil(time.Second, func() bool { return first.Err() != nil })
	app.Post(func() { c.finished(a, nil) })
	app.WaitUntil(time.Second, func() bool { return !c.active() })
	if !strings.HasSuffix(c.history[a], "连接结束 · 主动断开 ==========") || !strings.HasSuffix(c.history[b], "连接结束 · 断开时出错 ==========") {
		t.Fatal(c.logs.GetUntracked())
	}
}

func TestSessionLogsFollowLatest(t *testing.T) {
	dir := t.TempDir()
	var c *controller
	opts := []nsgotest.Option{nsgotest.Storage(map[string]string{})}
	if nsgotest.Target() == "" {
		opts = append(opts, nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
	}
	app := nsgotest.StartApp(t, func(cx *core.Scope) {
		c = start(cx, dir)
		for i := 0; i < 50; i++ {
			c.log("office.yaml", fmt.Sprintf("line %d", i))
		}
		c.openLogs()
		c.showLogs("office.yaml")
	}, opts...)
	all := app.Surface("title:会话日志")
	office := app.Surface("title:会话日志 · office")
	checkBottom := func() {
		t.Helper()
		app.Advance(50 * time.Millisecond)
		for _, window := range []*nsgotest.Surface{all, office} {
			view := window.Find("id:session-logs")
			if len(view.Children) != 1 || view.Children[0].Props.Selectable != core.SelectableOn {
				t.Fatal("session log text must be selectable for copying")
			}
			if end := view.Content.Height - view.Frame.Size.Height; end <= 0 || view.Offset.Y != end {
				t.Fatalf("scroll offset %v, want %v", view.Offset.Y, end)
			}
		}
	}
	checkBottom()
	app.Post(func() {
		for i := 50; i < 100; i++ {
			c.log("office.yaml", fmt.Sprintf("line %d", i))
		}
	})
	checkBottom()
	office.ScrollTo("id:session-logs", core.Point{})
	app.Post(func() { c.log("office.yaml", "line 100") })
	checkBottom()
	for _, log := range []string{c.logs.GetUntracked(), c.history["office.yaml"]} {
		lines := strings.Split(log, "\n")
		if len(lines) != 100 || !strings.HasSuffix(lines[0], "line 1") || !strings.HasSuffix(lines[99], "line 100") {
			t.Fatalf("unexpected log order: %q", log)
		}
	}
	office.ScrollTo("id:session-logs", core.Point{})
	app.Post(func() { c.log("other.yaml", "other session") })
	app.Advance(50 * time.Millisecond)
	if office.Find("id:session-logs").Offset.Y != 0 {
		t.Fatal("another session moved the office log")
	}
}
