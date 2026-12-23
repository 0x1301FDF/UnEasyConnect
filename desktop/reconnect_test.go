package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"uneasyconnect/internal/client"
)

func TestDesktopReconnect(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("uses in-process editor")
	}
	for _, protocol := range []string{"atrust", "topsec"} {
		t.Run(protocol, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "demo.yaml")
			data := "vpn: {protocol: " + protocol + ", server: 'https://vpn.example.com', username: demo, password: secret}\nnetwork: {mode: socks, socks_listen: '127.0.0.1:0'}\n"
			if err := os.WriteFile(path, []byte(data), 0600); err != nil {
				t.Fatal(err)
			}
			app := nsgotest.StartApp(t, func(cx *core.Scope) { start(cx, dir) }, nsgotest.Storage(map[string]string{}), nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
			w := app.Surface("title:UnEasyConnect")
			w.Press("配置")
			for _, want := range []bool{false, true} {
				w.Press("id:自动重连")
				w.Press("保存配置")
				f, err := client.OpenProfile(path)
				if err != nil {
					t.Fatal(err)
				}
				if got := f.Connection.Reconnect; (got == nil || *got) != want {
					t.Fatalf("expected reconnect=%v", want)
				}
			}
		})
	}
}
