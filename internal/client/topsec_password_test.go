package client

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"uneasyconnect/internal/easyconnect"
	"uneasyconnect/internal/topsec"
)

type topsecPasswordUI struct {
	prompts int
	saved   bool
}

func (ui *topsecPasswordUI) PromptPassword(ctx context.Context, path string, req PasswordRequest) (PasswordAnswer, error) {
	ui.prompts++
	if req.Username != "admin" || req.Validate("old-password", "old-password") == nil {
		return PasswordAnswer{}, fmt.Errorf("incorrect password request")
	}
	return PasswordAnswer{Password: "new-password"}, nil
}

func (ui *topsecPasswordUI) PasswordSaved(path string, file ProfileFile, err error) {
	ui.saved = err == nil && file.Path == path && file.VPN.Password == "new-password"
}

func TestTopsecPasswordChangeCLI(t *testing.T) {
	for _, scenario := range []string{"success", "desktop", "conflict", "cancel", "reject", "relogin-rejected", "ordinary-rejection", "nonterminal"} {
		t.Run(scenario, func(t *testing.T) {
			fixture, err := os.ReadFile("../../internal/topsec/testdata/auth_param.txt")
			if err != nil {
				t.Fatal(err)
			}
			policy := strings.ReplaceAll(strings.ReplaceAll(string(fixture), `auth_protocol:"1"`, `auth_protocol:"0"`), `data_protocol:"1"`, `data_protocol:"0"`)
			logins, changes, prompts := 0, 0, 0
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/vone/login/auth_param":
					fmt.Fprint(w, policy)
				case "/":
				case "/vone/login/user_pswd":
					logins++
					r.ParseForm()
					if scenario == "ordinary-rejection" {
						fmt.Fprint(w, `{"Ret":-40025}`)
					} else if logins == 1 || scenario == "relogin-rejected" {
						fmt.Fprint(w, `{"Ret":-40024}`)
					} else {
						if r.Form.Get("P") != "bmV3LXBhc3N3b3Jk" {
							t.Error("did not use new password")
						}
						fmt.Fprint(w, `{"Ret":0,"user_param":{"topafasfasfassession_id":"test"}}`)
					}
				case "/vone/chg_pwd":
					changes++
					if scenario == "reject" {
						w.Header().Set("X-sv-ret", "-40226")
					} else {
						w.Header().Set("X-sv-ret", "0")
					}
				default:
					t.Errorf("unexpected path %s", r.URL.Path)
				}
			}))
			defer server.Close()
			client, err := topsec.New(easyconnect.Options{Server: server.URL, Dialer: &net.Dialer{}, Timeout: time.Second, Insecure: true})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			path := filepath.Join(t.TempDir(), "vpn.yaml")
			data := fmt.Sprintf("vpn: {protocol: topsec, server: '%s', username: admin, password: old-password}\nnetwork: {mode: socks, socks_listen: '127.0.0.1:0'}\n", server.URL)
			if err := os.WriteFile(path, []byte(data), 0600); err != nil {
				t.Fatal(err)
			}
			cfg, e := loadConfig(path)
			if e != nil {
				t.Fatal(e)
			}
			cli := &topsecCLI{Client: client, cfg: &cfg}
			if scenario == "conflict" {
				if e := os.WriteFile(path, []byte(data+"# external edit\n"), 0600); e != nil {
					t.Fatal(e)
				}
			}
			if scenario == "desktop" {
				ui := &topsecPasswordUI{}
				cfg.passwordUI = ui
				err = cli.Login(context.Background(), cfg.Username, cfg.Password)
				prompts = ui.prompts
				file, e := OpenProfile(path)
				if !ui.saved || e != nil || file.VPN.Password != "new-password" || cfg.Password != "new-password" {
					t.Fatal("password was not updated", e, err)
				}
			} else if scenario == "nonterminal" {
				old := os.Stdin
				f, openErr := os.Open(os.DevNull)
				if openErr != nil {
					t.Fatal(openErr)
				}
				defer f.Close()
				os.Stdin = f
				defer func() { os.Stdin = old }()
				err = cli.Login(context.Background(), "admin", "old-password")
			} else {
				err = cli.loginWithPasswordChange(context.Background(), "admin", "old-password", func() (string, error) {
					prompts++
					if scenario == "cancel" {
						return "", errors.New("cancelled")
					}
					return "new-password", nil
				})
			}
			saved, e := loadConfig(path)
			wantPassword := "old-password"
			if scenario == "success" || scenario == "desktop" || scenario == "relogin-rejected" {
				wantPassword = "new-password"
			}
			if e != nil || saved.Password != wantPassword {
				t.Fatal("unexpected saved password", e)
			}
			if scenario == "success" || scenario == "desktop" || scenario == "conflict" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil {
				t.Fatal("expected failure")
			}
			wantLogins, wantChanges, wantPrompts := 1, 0, 1
			switch scenario {
			case "success", "desktop", "conflict", "relogin-rejected":
				wantLogins, wantChanges = 2, 1
			case "reject":
				wantChanges = 1
			case "ordinary-rejection", "nonterminal":
				wantPrompts = 0
			}
			if logins != wantLogins || changes != wantChanges || prompts != wantPrompts {
				t.Fatalf("logins=%d changes=%d prompts=%d", logins, changes, prompts)
			}
			if scenario == "relogin-rejected" && !strings.Contains(err.Error(), "密码已修改") {
				t.Fatal("lost successful-change notice")
			}
		})
	}
}
