package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"uneasyconnect/internal/client"
)

func TestDesktopManualHID(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("uses in-process editor")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "demo.yaml")
	data := "vpn: {protocol: easyconnect, server: 'https://vpn.example.com', username: demo, password: secret, easyconnect: {hid: {}}}\nnetwork: {mode: socks, socks_listen: '127.0.0.1:0'}\n"
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	app := nsgotest.StartApp(t, func(cx *core.Scope) { start(cx, dir) }, nsgotest.Storage(map[string]string{}), nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
	w := app.Surface("title:UnEasyConnect")
	w.Press("配置")
	w.Type("id:用户名", "1")
	w.Press("保存配置")
	w.Find("text:配置已保存")
	w.Press("高级设置")
	w.Press("id:手动指定硬件特征码")
	w.Press("保存配置")
	w.Find("text:请填写硬件特征码")
	w.Type("id:硬件特征码", strings.Repeat("a", 32))
	w.Type("id:MAC 地址", "02:00:00:00:00:01")
	w.Type("id:主机名", "laptop")
	w.Press("保存配置")
	f, err := client.OpenProfile(path)
	if err != nil {
		t.Fatal(err)
	}
	if hid := f.VPN.EasyConnect.HID; hid == nil || hid.HostName != "laptop" || hid.ID != strings.Repeat("a", 32) || hid.MAC != "02:00:00:00:00:01" {
		t.Fatal("missing HID")
	}
	w.Press("id:手动指定硬件特征码")
	w.Press("保存配置")
	if f, err := client.OpenProfile(path); err != nil || f.VPN.EasyConnect.HID != nil {
		t.Fatal("HID not cleared", err)
	}
}
