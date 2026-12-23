package main

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"uneasyconnect/internal/client"
)

func TestDesktopCertificate(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("in-process gateway")
	}
	for _, scenario := range []string{"accept", "cancel", "changed", "conflict", "disconnect"} {
		t.Run(scenario, func(t *testing.T) {
			var hits atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); w.WriteHeader(http.StatusForbidden) }))
			defer server.Close()
			dir := t.TempDir()
			path := filepath.Join(dir, "office.yaml")
			data := fmt.Sprintf("vpn: {protocol: easyconnect, server: '%s', username: demo, password: secret}\nnetwork: {mode: socks, socks_listen: '127.0.0.1:0'}\n# preserve\n", server.URL)
			want := fmt.Sprintf("%X", sha256.Sum256(server.Certificate().Raw))
			if scenario == "changed" {
				old := strings.Repeat("12", 32)
				data += "connection: {tls: {fingerprint: '" + old + "'}}\n"
				want = old + ", " + want
			}
			if err := os.WriteFile(path, []byte(data), 0600); err != nil {
				t.Fatal(err)
			}
			var c *controller
			app := nsgotest.StartApp(t, func(cx *core.Scope) { c = start(cx, dir); c.connect(path) }, nsgotest.Storage(map[string]string{}), nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
			app.WaitUntil(3*time.Second, func() bool { return c.sessions[path] != nil && c.sessions[path].state == "等待确认证书" })
			if hits.Load() != 0 {
				t.Fatal("request before confirmation")
			}
			win := app.Surface("title:确认网关证书 · office")
			switch scenario {
			case "cancel":
				win.Press("取消连接")
			case "disconnect":
				app.Post(func() { c.stop(path) })
			default:
				if scenario == "conflict" {
					data += "# external\n"
					if err := os.WriteFile(path, []byte(data), 0600); err != nil {
						t.Fatal(err)
					}
				}
				win.Press("加入白名单并重试")
			}
			app.WaitUntil(3*time.Second, func() bool { return !c.active() })
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if scenario == "accept" || scenario == "changed" {
				f, err := client.OpenProfile(path)
				if err != nil || f.Connection.TLS.Fingerprint != want || c.file.Connection.TLS.Fingerprint != want || hits.Load() != 1 || !strings.Contains(string(raw), "# preserve") {
					t.Fatalf("wrong result %s %v hits=%d", raw, err, hits.Load())
				}
			} else if string(raw) != data || hits.Load() != 0 {
				t.Fatal("unconfirmed trust or stale overwrite")
			}
		})
	}
}
