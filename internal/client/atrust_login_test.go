package client

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"uneasyconnect/internal/easyconnect"
)

type atrustPrompt func(easyconnect.Challenge) (string, error)

func (p atrustPrompt) PromptChallenge(_ context.Context, _ string, ch easyconnect.Challenge) (string, error) {
	return p(ch)
}

func TestATrustInteractiveLogin(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, step, kind string }{
		{"sms", `"nextService":"auth/sms"`, "sms"},
		{"smsID", `"nextService":"auth/sendSms","nextServiceList":[{"authType":"auth/sms","authId":"phone"}]`, "sms"},
		{"custom", `"nextService":"auth/customSms"`, "sms"},
		{"radius", `"nextService":"auth/token","nextServiceList":[{"authType":"auth/token","subType":"radius"}]`, "radius"},
		{"encrypted", `"nextService":"auth/challenge"`, "radius"},
		{"unbind", `"nextService":"auth/bindAuthDevice"`, "device"},
		{"cancel", `"nextService":"auth/bindAuthDevice"`, "device"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var sent, verified atomic.Bool
			const device = "00112233445566778899aabbccddeeff"
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				var body map[string]any
				if r.Method == "POST" && strings.Contains(r.Header.Get("Content-Type"), "application/json") {
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
						t.Error(err)
					}
				}
				switch r.URL.Path {
				case "/passport/v1/public/authConfig":
					fmt.Fprintf(w, `{"code":0,"data":{"pubKey":"%x","pubKeyExp":"65537","authServerInfoList":[{"authType":"auth/psw","loginDomain":"a"},{"authType":"auth/cas"},{"authType":"auth/psw","loginDomain":"b","authName":"Office"}]}}`, key.N)
					return
				case "/passport/v1/auth/psw":
					if body["username"] != "demo@b" {
						t.Error("incorrect domain")
					}
					fmt.Fprintf(w, `{"code":0,"data":{"ticket":"ticket",%s}}`, tc.step)
					return
				case "/controller/v1/public/reportEnv":
					if body["deviceId"] != device {
						t.Error("incorrect device")
					}
				case "/passport/v1/public/phoneNumber":
					fmt.Fprint(w, `{"code":0,"data":{"phoneNumber":"123****"}}`)
					return
				case "/passport/v1/auth/sms":
					if r.Method == "GET" {
						sent.Store(true)
						if (r.URL.Query().Get("authId") == "phone") != (tc.name == "smsID") {
							t.Error("wrong SMS mode")
						}
					} else if tc.name == "smsID" {
						verified.Store(sent.Load() && body["authId"] == "phone" && body["code"] == "012345")
					} else {
						verified.Store(sent.Load() && r.FormValue("code") == "012345")
					}
				case "/passport/v1/auth/customSms":
					if r.URL.Query().Get("action") == "checkcustomcode" {
						verified.Store(sent.Load() && body["customCode"] == "012345")
					} else {
						sent.Store(true)
					}
				case "/passport/v1/auth/token":
					verified.Store(body["radiusToken"] == "012345")
				case "/passport/v1/auth/challenge":
					token, _ := body["radiusToken"].(string)
					verified.Store(len(token) > 32 && token != "012345")
				case "/passport/v1/auth/bindAuthDevice":
					if body["unbindList"] == "[]" {
						fmt.Fprint(w, `{"code":0,"data":{"bindStatus":1,"curBindNum":3,"bindNumLimit":2,"trustedDeviceList":[{"id":"first"},{"id":"second"},{"id":"third"}]}}`)
						return
					}
					if tc.name == "cancel" {
						t.Error("unbound after cancellation")
					}
					verified.Store(body["unbindList"] == `["first","third"]`)
				case "/passport/v1/user/onlineInfo":
					if !verified.Load() {
						t.Error("verification not completed")
					}
					fmt.Fprint(w, `{"code":0,"data":{"username":"demo"}}`)
					return
				default:
					t.Errorf("unexpected request %s", r.URL.Path)
				}
				fmt.Fprint(w, `{"code":0}`)
			}))
			defer srv.Close()
			path := writeConfig(t, fmt.Sprintf("vpn: {protocol: atrust, server: '%s', username: demo, password: secret, atrust: {device_id: '%s'}}\nconnection: {tls: {verify: false}}\nnetwork: {mode: tun}\n", srv.URL, device))
			cfg, err := loadCommandConfig(path, "login", "", false)
			if err != nil {
				t.Fatal(err)
			}
			prompts := 0
			m := Manager{ChallengeUI: atrustPrompt(func(ch easyconnect.Challenge) (string, error) {
				prompts++
				if prompts == 1 {
					if ch.Kind != "domain" || len(ch.Choices) != 2 || ch.Choices[1] != "Office (b)" {
						t.Fatal("domain choices")
					}
					return "2", nil
				}
				if ch.Kind != tc.kind {
					t.Fatal("wrong challenge", ch.Kind)
				}
				if ch.Kind == "device" {
					if ch.Required != 2 || len(ch.Choices) != 3 {
						t.Fatal("wrong quota")
					}
					if tc.name == "cancel" {
						return "", context.Canceled
					}
					return "1,3", nil
				}
				return "012345", nil
			})}
			cfg.session, err = m.acquire(path)
			if err != nil {
				t.Fatal(err)
			}
			err = runConfigured(t.Context(), &cfg, path, io.Discard, false, func() {})
			if tc.name == "cancel" {
				if !errors.Is(err, context.Canceled) {
					t.Fatal("expected cancellation", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if prompts != 2 {
				t.Fatal("unexpected prompt count", prompts)
			}
			if _, err := os.Stat(path + ".atrust-device-id"); !os.IsNotExist(err) {
				t.Fatal("explicit ID should not create sidecar")
			}
		})
	}
}

func TestTerminalSelection(t *testing.T) {
	for _, tc := range []struct {
		kind    string
		answers []string
		want    string
	}{
		{"domain", []string{"0", "3", "2"}, "2"},
		{"device", []string{"1,1", "2,1", "y"}, "2,1"},
		{"device", []string{"1,2", ""}, ""},
		{"device", []string{""}, ""},
	} {
		ch := easyconnect.Challenge{Kind: tc.kind, Choices: []string{"A", "B"}, Required: 2}
		if tc.kind == "domain" {
			ch.Required = 1
		}
		var out strings.Builder
		got, err := promptSelection(ch, &out, func() (string, error) {
			if len(tc.answers) == 0 {
				return "", io.EOF
			}
			v := tc.answers[0]
			tc.answers = tc.answers[1:]
			return v, nil
		})
		if got != tc.want || (tc.want == "" && !errors.Is(err, context.Canceled)) || len(tc.answers) != 0 {
			t.Fatal(got, err)
		}
		if tc.want == "2,1" && !strings.Contains(out.String(), "B\nA\n确认解绑") {
			t.Error("missing confirmation")
		}
	}
}
