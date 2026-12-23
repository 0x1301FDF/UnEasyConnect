package atrust

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"uneasyconnect/internal/diagnostic"
	"uneasyconnect/internal/easyconnect"
)

func TestBrowserInstanceReordering(t *testing.T) {
	for _, method := range []string{"cas", "oauth2", "https_oauth2", "dingtalk", "govDingtalk", "feishu", "qywechat"} {
		for _, scenario := range []string{"auto", "fixed", "removed", "stale", "temporary", "duplicate"} {
			if method == "cas" && scenario == "stale" {
				continue
			}
			t.Run(method+"/"+scenario, func(t *testing.T) {
				kind := AuthType(method)
				path := "/passport/v1/" + kind
				var configs, callbacks, checks atomic.Int32
				srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch r.URL.Path {
					case "/passport/v1/public/authConfig":
						n := configs.Add(1)
						state := fmt.Sprintf("private-state-%d", n)
						u := "https://" + r.Host
						entry := "https://id.example/login?state=" + state
						if method == "oauth2" {
							entry = "/passport/v1/public/oauth2Getcode?state=" + state
						}
						first := map[string]any{"authType": kind, "authId": "private-id-1", "loginDomain": "office", "authName": "One", "loginUrl": entry}
						if method == "dingtalk" {
							first["loginUrl"] = "http://bad.invalid/"
							first["dingTalkQrcodeConf"] = map[string]any{"supportNewAPI": true, "appKey": "private-key", "corpId": "private-corp", "redirect_uri": u + path, "state": state}
						}
						second := map[string]any{"authType": kind, "authId": "private-id-2", "loginDomain": "office", "authName": "Two", "loginUrl": "https://other.example/?state=other"}
						list := []map[string]any{first, second}
						if n > 1 {
							list = []map[string]any{second, first}
							if scenario == "removed" {
								list = list[:1]
							}
						}
						if scenario == "fixed" {
							list = append(list, map[string]any{"authType": kind, "authId": "third", "loginDomain": "other", "loginUrl": "https://other.example/?state=third"})
						}
						json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": map[string]any{"authServerInfoList": list, "csrfToken": state}})
					case path:
						callbacks.Add(1)
						q := r.URL.Query()
						if q.Get("state") != "private-state-2" || r.Header.Get("x-csrf-token") != "private-state-2" {
							t.Error("stale configuration")
						}
						if method == "dingtalk" && (q.Get("authCode") != "private-code" || q.Has("code") || q.Get("supportNewAPI") != "1") {
							t.Error("new API was not identified")
						}
						http.SetCookie(w, &http.Cookie{Name: "sid", Value: "private-sid", Path: "/"})
						portal := "https://" + r.Host + "/portal/shortcut.html"
						if method == "dingtalk" || method == "feishu" || method == "govDingtalk" {
							portal = "/portal/qrcode_middle.html"
						}
						w.Header().Set("Location", portal+"?data="+url.QueryEscape(`{"ticket":"private-ticket"}`)+"&nextService=auth%2FauthCheck")
						w.WriteHeader(http.StatusFound)
					case "/passport/v1/auth/authCheck":
						checks.Add(1)
						fmt.Fprint(w, `{"code":0}`)
					case "/passport/v1/user/logout", "/passport/v1/user/onlineInfo":
						fmt.Fprint(w, `{"code":0,"data":{"username":"demo"}}`)
					default:
						t.Error("unexpected gateway request", r.URL.Path)
						http.NotFound(w, r)
					}
				}))
				defer srv.Close()
				pool := x509.NewCertPool()
				pool.AddCert(srv.Certificate())
				domain := ""
				if scenario == "fixed" {
					domain = "office"
				}
				var selected, opened int
				c, err := New(easyconnect.Options{Server: srv.URL, RootCAs: pool, Dialer: &net.Dialer{}, Timeout: time.Second, ChallengeHandler: func(_ context.Context, ch easyconnect.Challenge) (string, error) {
					if ch.Kind == "domain" {
						selected++
						if strings.Join(ch.Choices, "|") != "One (office)|Two (office)" {
							t.Fatal("wrong instance choices", ch.Choices)
						}
						return "1", nil
					}
					opened++
					if !strings.Contains(ch.LoginURL, "private-state-2") || strings.Contains(ch.LoginURL, "other.example") {
						t.Fatal("failed to reselect instance")
					}
					if method == "oauth2" && !strings.HasPrefix(ch.LoginURL, srv.URL+"/passport/v1/public/oauth2Getcode?") {
						t.Fatal("incorrect relative URL")
					}
					field := "code"
					if method == "cas" {
						field = "ticket"
					}
					if method == "dingtalk" {
						if !ch.Scan.Automatic() || ch.Scan.Mode != "ding_new" {
							t.Fatal("new DingTalk not ready")
						}
						field = "authCode"
					}
					callback := srv.URL + path + "?" + field + "=private-code&sfDomain=office&state=private-state-2"
					switch scenario {
					case "stale":
						callback = strings.Replace(callback, "state-2", "state-1", 1)
					case "temporary":
						callback += "&tmp_code=temporary"
					case "duplicate":
						callback += "&" + field + "=other"
					}
					return callback, nil
				}}, domain, "00112233445566778899aabbccddeeff")
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				c.SetLoginMethod(method)
				var logs strings.Builder
				var mu sync.Mutex
				ctx := diagnostic.Start(diagnostic.WithSink(t.Context(), func(line string) { mu.Lock(); defer mu.Unlock(); logs.WriteString(line) }), "atrust")
				err = c.Login(ctx, "", "")
				success := scenario == "auto" || scenario == "fixed"
				if (err == nil) != success || selected != 1 || (opened == 1) != (scenario != "removed") || (callbacks.Load() == 1) != success || (checks.Load() == 1) != success {
					t.Fatalf("login err=%v selected=%d opened=%d callbacks=%d checks=%d", err, selected, opened, callbacks.Load(), checks.Load())
				}
				mu.Lock()
				defer mu.Unlock()
				for _, secret := range []string{"private-", "office", "id.example", srv.Listener.Addr().String()} {
					if strings.Contains(logs.String()+fmt.Sprint(err), secret) {
						t.Fatal("sensitive data disclosed")
					}
				}
			})
		}
	}
}
