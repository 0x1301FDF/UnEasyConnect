package topsec

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"uneasyconnect/internal/easyconnect"
)

func TestForcedPasswordChange(t *testing.T) {
	for _, required := range []int{-40022, -40023, -40024, -40199} {
		for _, outcome := range []string{"header", "json", "reject", "missing", "disconnect"} {
			t.Run(fmt.Sprintf("%d/%s", required, outcome), func(t *testing.T) {
				logins, changes := 0, 0
				identity := ""
				s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch r.URL.Path {
					case "/vone/login/auth_param":
						fmt.Fprint(w, strings.ReplaceAll(strings.ReplaceAll(string(fixture(t)), `auth_protocol:"1"`, `auth_protocol:"0"`), `data_protocol:"1"`, `data_protocol:"0"`))
					case "/":
						http.SetCookie(w, &http.Cookie{Name: "portal", Value: "ready", Path: "/"})
					case "/vone/login/user_pswd":
						logins++
						r.ParseForm()
						if logins == 1 {
							identity = r.Form.Get("S_CODE")
							fmt.Fprintf(w, `{"Ret":%d}`, required)
						} else {
							if r.Form.Get("P") != "TmV3KyY9MTIzIQ==" || r.Form.Get("S_CODE") != identity {
								t.Error("new password or device identity changed")
							}
							if _, err := r.Cookie("sv_un"); err == nil {
								t.Error("stale change cookies retained")
							}
							fmt.Fprint(w, `{"Ret":0,"user_param":{"topafasfasfassession_id":"test-session"}}`)
						}
					case "/vone/chg_pwd":
						changes++
						r.ParseForm()
						if r.Method != "POST" || len(r.PostForm) != 3 || r.Form.Get("U") != "YWRtaW4=" || r.Form.Get("P1") != "T2xkKyY9MTIzIQ==" || r.Form.Get("P2") != "TmV3KyY9MTIzIQ==" {
							t.Error("incorrect change request")
						}
						for k, v := range map[string]string{"sv_un": "YWRtaW4=", "portal": "ready", "login_err_num": "0", "topsecsvuilanguage": "chinese"} {
							cookie, err := r.Cookie(k)
							if err != nil || cookie.Value != v {
								t.Errorf("missing cookie %s", k)
							}
						}
						switch outcome {
						case "header":
							w.Header().Set("X-sv-ret", "0")
						case "json":
							fmt.Fprint(w, `{"Ret":0}`)
						case "reject":
							w.Header().Set("X-sv-ret", "-40226")
						case "missing":
							fmt.Fprint(w, "secret response without status")
						case "disconnect":
							conn, _, _ := w.(http.Hijacker).Hijack()
							conn.Close()
						}
					default:
						t.Errorf("unexpected request path %s", r.URL.Path)
					}
				}))
				defer s.Close()
				c, err := New(easyconnect.Options{Server: s.URL, Dialer: &net.Dialer{}, Timeout: time.Second, Insecure: true})
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				ctx := context.Background()
				if c.ChangePassword(ctx, "admin", "Old+&=123!", "New+&=123!") == nil {
					t.Fatal("allowed change before login")
				}
				var ae *AuthError
				if err = c.Login(ctx, "admin", "Old+&=123!", nil); !errors.As(err, &ae) || !ae.RequiresPasswordChange() {
					t.Fatal(err)
				}
				if c.ChangePassword(ctx, "other", "Old+&=123!", "New+&=123!") == nil {
					t.Fatal("allowed different account")
				}
				if c.ChangePassword(ctx, "admin", "wrong", "New+&=123!") == nil {
					t.Fatal("allowed different original password")
				}
				if c.ChangePassword(ctx, "admin", "Old+&=123!", "Old+&=123!") == nil {
					t.Fatal("allowed unchanged password")
				}
				err = c.ChangePassword(ctx, "admin", "Old+&=123!", "New+&=123!")
				success := outcome == "header" || outcome == "json"
				if success && err != nil {
					t.Fatal(err)
				}
				if !success && (err == nil || strings.Contains(err.Error(), "secret response")) {
					t.Fatal("missing or unsafe error")
				}
				if c.ChangePassword(ctx, "admin", "Old+&=123!", "New+&=123!") == nil {
					t.Fatal("allowed replay")
				}
				err = c.Login(ctx, "admin", "New+&=123!", nil)
				if success && err != nil {
					t.Fatal(err)
				}
				if !success && err == nil {
					t.Fatal("allowed login after uncertain or rejected change")
				}
				want := 1
				if success {
					want = 2
				}
				if changes != 1 || logins != want {
					t.Fatalf("changes=%d logins=%d", changes, logins)
				}
			})
		}
	}
}

func TestPasswordChangeStatus(t *testing.T) {
	for _, tc := range []struct {
		header, body string
		ok           bool
		code         int
	}{
		{"0", "", true, 0}, {"", `{"Ret":0}`, true, 0}, {"-40226", "", true, -40226},
		{"", "", false, 0}, {"", `{"Ret":null}`, false, 0}, {"", `{"Ret":"0"}`, false, 0},
		{"garbage", `{"Ret":0}`, false, 0}, {"0", `{"Ret":-40226}`, false, 0},
	} {
		h := http.Header{}
		if tc.header != "" {
			h.Set("X-sv-ret", tc.header)
		}
		code, err := passwordChangeStatus([]byte(tc.body), h)
		if (err == nil) != tc.ok || (tc.ok && code != tc.code) {
			t.Errorf("unexpected status: code=%d err=%v", code, err)
		}
	}
	h := http.Header{"X-Sv-Ret": []string{"0", "-40226"}}
	if _, err := passwordChangeStatus(nil, h); err == nil {
		t.Fatal("accepted duplicate status")
	}
}

func TestPasswordChangeCredentialDigest(t *testing.T) {
	// User and password boundaries cannot collide; no plaintext retained in Client.
	if credentialDigest("ab", "c") == credentialDigest("a", "bc") {
		t.Fatal("ambiguous credential binding")
	}
	if base64.StdEncoding.EncodeToString([]byte("Old+&=123!")) != "T2xkKyY9MTIzIQ==" {
		t.Fatal("bad fixture")
	}
}
