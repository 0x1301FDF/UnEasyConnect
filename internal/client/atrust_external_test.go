package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"uneasyconnect/internal/atrust"
	"uneasyconnect/internal/easyconnect"
)

func TestATrustBrowserLogin(t *testing.T) {
	for _, method := range []string{"cas", "https_oauth2", "oauth2", "dingtalk", "govDingtalk", "qywechat", "feishu"} {
		for _, scenario := range []string{"success", "mixed", "cancel", "expired", "wrong-host", "wrong-path", "wrong-domain", "duplicate", "wrong-state", "bad-redirect", "background", "wrong-scheme", "invalid-link", "unknown"} {
			if scenario == "wrong-state" && method == "cas" {
				continue
			}
			t.Run(method+"/"+scenario, func(t *testing.T) {
				kind := atrust.AuthType(method)
				prompt, field := "cas", "ticket"
				if method != "cas" {
					prompt, field = "oauth2", "code"
				}
				const loginURL = "https://auth.example/login?state=session-state"
				var callbacks, reports atomic.Int32
				srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch r.URL.Path {
					case "/passport/v1/public/authConfig":
						infos := []map[string]string{{"authType": kind, "loginDomain": "office", "loginUrl": loginURL}}
						if scenario == "mixed" {
							infos = append([]map[string]string{{"authType": "auth/psw", "loginDomain": "office"}, {"authType": "auth/other", "loginDomain": "office"}, {"authType": kind, "loginDomain": "other", "loginUrl": "https://other.example"}, {"authType": kind, "loginDomain": "office", "loginUrl": "http://invalid.example"}, {"authType": kind, "loginDomain": "invalid", "loginUrl": "http://invalid.example"}}, infos...)
						}
						if scenario == "invalid-link" {
							infos[0]["loginUrl"] = "http://private-login/"
						}
						if scenario == "unknown" {
							infos[0]["authType"] = "auth/other"
						}
						json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": map[string]any{"authServerInfoList": infos, "csrfToken": "anti-csrf"}})
					case "/passport/v1/" + kind:
						callbacks.Add(1)
						if r.URL.Query().Get(field) != "private-code" || r.Header.Get("x-csrf-token") != "anti-csrf" {
							t.Error("incorrect callback request")
						}
						if scenario == "expired" {
							w.WriteHeader(http.StatusGone)
							return
						}
						host := r.Host
						if scenario == "bad-redirect" {
							host = "other.example"
						}
						http.SetCookie(w, &http.Cookie{Name: "sid", Value: "session", Path: "/"})
						w.Header().Set("Location", "https://"+host+"/portal/shortcut.html?data="+url.QueryEscape(`{"ticket":"private-ticket","env":{"need":true},"nextService":"auth/authCheck"}`))
						w.WriteHeader(http.StatusFound)
					case "/controller/v1/public/reportEnv":
						reports.Add(1)
						var body struct{ Ticket string }
						if json.NewDecoder(r.Body).Decode(&body) != nil || body.Ticket != "private-ticket" {
							t.Error("missing verified ticket")
						}
						fmt.Fprint(w, `{"code":0}`)
					case "/passport/v1/auth/authCheck":
						fmt.Fprint(w, `{"code":0}`)
					case "/passport/v1/user/logout":
						fmt.Fprint(w, `{"code":0}`)
						return
					case "/passport/v1/user/onlineInfo":
						fmt.Fprint(w, `{"code":0,"data":{"username":"demo"}}`)
					default:
						t.Error("unexpected endpoint", r.URL.Path)
					}
				}))
				defer srv.Close()
				path := writeConfig(t, fmt.Sprintf("vpn: {protocol: atrust, server: '%s', atrust: {login_method: %s}}\nconnection: {tls: {verify: false}}\nnetwork: {mode: tun}\n", srv.URL, method))
				cfg, err := loadCommandConfig(path, "login", "", false)
				if err != nil {
					t.Fatal(err)
				}
				prompts := 0
				m := Manager{ChallengeUI: challengePromptFunc(func(ch easyconnect.Challenge) (string, error) {
					if ch.Kind == "domain" {
						if scenario != "mixed" || strings.Join(ch.Choices, ",") != "other,office" {
							t.Fatal("wrong domains", ch.Choices)
						}
						return "2", nil
					}
					prompts++
					if ch.Kind != prompt || ch.LoginURL != loginURL {
						t.Fatal("wrong challenge")
					}
					addr := srv.URL + "/passport/v1/" + kind + "?sfDomain=office&state=session-state&" + field + "=private-code"
					switch scenario {
					case "cancel":
						return "", context.Canceled
					case "wrong-host":
						addr = strings.Replace(addr, srv.URL, "https://other.example", 1)
					case "wrong-scheme":
						addr = strings.Replace(addr, "https:", "http:", 1)
					case "wrong-path":
						addr = strings.Replace(addr, kind, "auth/other", 1)
					case "wrong-domain":
						addr = strings.Replace(addr, "office", "other", 1)
					case "duplicate":
						addr += "&" + field + "=duplicate"
					case "wrong-state":
						addr = strings.Replace(addr, "session-state", "other", 1)
					}
					return addr, nil
				})}
				cfg.session, err = m.acquire(path)
				if err != nil {
					t.Fatal(err)
				}
				defer cfg.session.release()
				err = runConfigured(t.Context(), &cfg, path, io.Discard, scenario == "background", func() {})
				success := scenario == "success" || scenario == "mixed"
				if (err == nil) != success || err != nil && (retrySession(err) || strings.Contains(err.Error(), "private-")) {
					t.Fatal("unexpected login outcome", err)
				}
				if scenario == "cancel" && !errors.Is(err, context.Canceled) {
					t.Fatal(err)
				}
				if scenario == "unknown" && !strings.Contains(err.Error(), "auth/other") {
					t.Fatal(err)
				}
				wantPrompts := 1
				if scenario == "invalid-link" || scenario == "unknown" || scenario == "background" {
					wantPrompts = 0
				}
				var wantCallbacks, wantReports int32
				if success || scenario == "expired" || scenario == "bad-redirect" {
					wantCallbacks = 1
				}
				if success {
					wantReports = 1
				}
				if callbacks.Load() != wantCallbacks || reports.Load() != wantReports || prompts != wantPrompts {
					t.Fatal("unexpected callback counts", prompts, callbacks.Load(), reports.Load())
				}
			})
		}
	}
}
