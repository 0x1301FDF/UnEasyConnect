package main

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"uneasyconnect/internal/client"
)

func startOverview(t *testing.T) (*nsgotest.App, *controller) {
	t.Helper()
	dir := t.TempDir()
	for _, p := range []struct{ name, protocol, network string }{
		{"总部办公", "easyconnect", "mode: socks, socks_listen: '127.0.0.1:1081'"},
		{"远程接入", "atrust", "mode: tun"},
		{"研发环境", "topsec", "mode: tun"},
	} {
		data := fmt.Sprintf("vpn: {protocol: %s, server: 'https://vpn.example.com', username: demo, password: demo}\nnetwork: {%s}\n", p.protocol, p.network)
		if err := os.WriteFile(filepath.Join(dir, p.name+".yaml"), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	opts := []nsgotest.Option{nsgotest.Storage(map[string]string{})}
	if nsgotest.Target() == "" {
		opts = append(opts, nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
	}
	var c *controller
	app := nsgotest.StartApp(t, func(cx *core.Scope) { c = start(cx, dir) }, opts...)
	return app, c
}

func TestOverviewProfileStates(t *testing.T) {
	app, c := startOverview(t)
	w := app.Surface("title:UnEasyConnect")
	checkIdle := func() {
		t.Helper()
		w.Find(`text:"未连接"`)
		w.Find(`text:"3 个配置"`)
		w.Find("text:EasyConnect · SOCKS5")
		w.Find("text:aTrust · TUN")
		w.Find("text:TopSAP · TUN")
		if w.Exists("text:未连接 ·") || w.Exists("text:全部断开") {
			t.Fatal("idle overview shows a redundant group or disconnect action")
		}
	}
	checkIdle()
	if nsgotest.Target() != "" {
		w.Screenshot("overview-idle")
	}

	path := filepath.Join(c.dir, "总部办公.yaml")
	app.Post(func() {
		done := make(chan struct{})
		close(done)
		c.sessions[path] = &connection{
			state: "已连接", protocol: "EasyConnect", gateway: "vpn.example.com",
			listen: "127.0.0.1:1081", cancel: func() {}, done: done,
		}
		c.updateStatus()
	})
	w.Find("text:已连接 1 个 VPN")
	w.Find("text:未连接 · 2")
	w.Find("text:全部断开")
	if w.Exists("text:3 个配置") {
		t.Fatal("idle count remains visible alongside the active session")
	}
	if nsgotest.Target() != "" {
		w.Screenshot("overview-mixed")
	}
	w.Press("全部断开")
	w.Find("text:1 个会话处理中")
	app.Post(func() { c.finished(path, nil) })
	checkIdle()
}

func TestOverviewRouteLayout(t *testing.T) {
	app, c := startOverview(t)
	path := filepath.Join(c.dir, "远程接入.yaml")
	routes := []string{"10.20.14.64/31", "10.20.3.250/32", "10.20.5.166/32", "10.20.14.63/32", "10.20.2.0/24", "10.20.6.0/24", "10.20.10.0/24"}
	info := client.TunnelInfo{Interface: "utun8", IP: netip.MustParseAddr("10.0.0.2")}
	for _, route := range routes[:4] {
		info.Routes = append(info.Routes, netip.MustParsePrefix(route))
	}
	app.Post(func() {
		done := make(chan struct{})
		close(done)
		c.sessions[path] = &connection{
			state: "已连接", protocol: "aTrust", gateway: "vpn.example.com", tunnel: info,
			connectedAt: c.app.Now(), cancel: func() {}, done: done,
		}
		c.updateStatus()
	})
	w := app.Surface("title:UnEasyConnect")
	w.Find("text:系统路由 · 4 条")
	checkColumn := func(indices ...int) {
		t.Helper()
		var lines []string
		for _, i := range indices {
			lines = append(lines, routes[i])
		}
		if got := w.Find("text:" + lines[0]).Text; got != strings.Join(lines, "\n") {
			t.Fatalf("route column %v = %q", indices, got)
		}
	}
	checkColumn(0, 2)
	checkColumn(1, 3)
	if nsgotest.Target() != "" {
		w.Screenshot("overview-four-routes")
	}
	for _, route := range routes[4:] {
		info.Routes = append(info.Routes, netip.MustParsePrefix(route))
	}
	c.manager.OnTunnel(path, info)
	w.WaitFor("text:系统路由 · 7 条", time.Second)
	checkColumn(0, 3)
	checkColumn(1, 4)
	checkColumn(2, 5)
	if nsgotest.Target() == "" {
		w.Press("复制路由")
		var got string
		app.Post(func() { c.app.ReadClipboard(func(s string) { got = s }) })
		app.Advance(50 * time.Millisecond)
		if got != strings.Join(routes, "\n") {
			t.Fatalf("copied routes = %q", got)
		}
	}
	w.Press("展开全部")
	checkColumn(0, 3, 5)
	checkColumn(1, 4, 6)
	checkColumn(2)
}
