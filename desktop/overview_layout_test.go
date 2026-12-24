package main

import (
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

func TestWindowsConnectionLayout(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("simulated Windows title bar and window geometry")
	}
	dir := t.TempDir()
	name := strings.Repeat("杭州总部办公VPN测试", 3)
	path := filepath.Join(dir, name+".yaml")
	tunPath := filepath.Join(dir, "tunnel.yaml")
	const vpn = "vpn: {protocol: easyconnect, server: 'https://vpn.example.com', username: demo, password: demo}\n"
	for file, network := range map[string]string{
		path:    "network: {mode: socks, socks_listen: '127.0.0.1:0'}\n",
		tunPath: "network: {mode: tun}\n",
	} {
		if err := os.WriteFile(file, []byte(vpn+network), 0600); err != nil {
			t.Fatal(err)
		}
	}
	const addr = "127.0.0.1:51234"
	tunnel := client.TunnelInfo{
		Interface: "UnEasyConnect-12345-1",
		IP:        netip.MustParseAddr("192.168.123.123"),
		DNS:       []netip.Addr{netip.MustParseAddr("192.168.112.123"), netip.MustParseAddr("192.168.112.124")},
	}
	app := nsgotest.StartApp(t, func(cx *core.Scope) {
		c := start(cx, dir)
		done := make(chan struct{})
		close(done)
		c.sessions[path] = &connection{state: "已连接", listen: addr, cancel: func() {}, done: done}
		c.sessions[tunPath] = &connection{state: "已连接", tunnel: tunnel, connectedAt: cx.Now().Add(-time.Hour), cancel: func() {}, done: done}
		c.updateStatus()
	}, nsgotest.Storage(map[string]string{}), nsgotest.Environment(core.Environment{OS: core.OSWindows, Idiom: core.IdiomDesktop}))
	app.SetWindowEnvironment("UnEasyConnect", func(e *core.Environment) {
		e.TitleBar = core.Edges{Top: 48, Right: 112}
	})
	w := app.Surface("title:UnEasyConnect")
	right := func(b core.Bounds) core.Points { return b.Origin.X + b.Size.Width }
	for _, width := range []core.Points{1020, 940} {
		w.Resize(width, 550)
		nic := w.Find("text:" + tunnel.Interface).Bounds()
		ip := w.Find("text:" + tunnel.IP.String()).Bounds()
		first := w.Find("text:" + tunnel.DNS[0].String()).Bounds()
		second := w.Find("text:" + tunnel.DNS[1].String()).Bounds()
		clock := w.Find("text:在线时长").Bounds()
		if right(nic) > ip.Origin.X || right(ip) > first.Origin.X || right(first) > clock.Origin.X || right(second) > clock.Origin.X {
			t.Fatalf("overlapping tunnel details at width %v: %v %v %v %v %v", width, nic, ip, first, second, clock)
		}
		if width == 940 && second.Origin.Y < first.Origin.Y+first.Size.Height {
			t.Fatalf("expected DNS servers to wrap in the narrow window: %v %v", first, second)
		}
	}
	w.Press("id:sidebar-panel >> " + name)
	for _, width := range []core.Points{940, 1020, 1200} {
		w.Resize(width, 550)
		title := w.Find("id:content-header >> text:" + name).Bounds()
		status := w.Find("id:content-header >> text:已连接").Parent.Bounds()
		copyButton := w.Find("id:content-header >> text:" + addr + " · 复制").Bounds()
		if title.Size.Width < 60 || right(title) > status.Origin.X || right(status) > copyButton.Origin.X {
			t.Fatalf("clipped title or status at width %v: %v %v %v", width, title, status, copyButton)
		}
	}
	w.Find("id:content-header >> text:EasyConnect · SOCKS5")
}
