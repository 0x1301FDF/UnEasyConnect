package client

import (
	"bytes"
	"fmt"
	"image"
	"image/png"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"uneasyconnect/internal/easyconnect"
)

func TestTerminalRefresh(t *testing.T) {
	for _, kind := range []string{"captcha", "click-captcha", "sms", "totp", "radius"} {
		answer, err := terminalAnswer(kind, "/refresh", nil)
		if kind == "captcha" || kind == "click-captcha" {
			if err != easyconnect.ErrRefreshCaptcha || answer != "" {
				t.Fatal(kind, err)
			}
		} else if err != nil || answer != "/refresh" {
			t.Fatal(kind, err)
		}
	}
}

func TestTopsecRefreshLogin(t *testing.T) {
	fixture, err := os.ReadFile("../topsec/testdata/auth_param.txt")
	if err != nil {
		t.Fatal(err)
	}
	policy := strings.ReplaceAll(string(fixture), `protocol:"1"`, `protocol:"0"`)
	var images, posts atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/vone/login/auth_param":
			fmt.Fprint(w, policy)
		case "/":
		case "/vone/login/gid":
			n := int(images.Add(1))
			http.SetCookie(w, &http.Cookie{Name: "cgid", Value: fmt.Sprint(n), Path: "/vone/login/", Secure: true})
			if err := png.Encode(w, image.NewGray(image.Rect(0, 0, n, 8))); err != nil {
				t.Error(err)
			}
		case "/vone/login/user_pswd":
			if posts.Add(1) == 1 {
				fmt.Fprint(w, `{"Ret":-40016}`)
				return
			}
			cookie, err := r.Cookie("cgid")
			if err != nil || cookie.Value != "2" || r.FormValue("Gid") != "answer" {
				t.Error("incorrect image binding")
			}
			fmt.Fprint(w, `{"Ret":0,"topafasfasfassession_id":"test"}`)
		case "/vone/login/logout":
			fmt.Fprint(w, `{"Ret":0}`)
		default:
			t.Error("unexpected path", r.URL.Path)
		}
	}))
	defer srv.Close()
	path := writeConfig(t, fmt.Sprintf("vpn: {protocol: topsec, server: '%s', username: demo, password: secret}\nconnection: {tls: {verify: false}}\nnetwork: {mode: tun}\n", srv.URL))
	cfg, err := loadCommandConfig(path, "login", "", false)
	if err != nil {
		t.Fatal(err)
	}
	prompts := 0
	manager := Manager{ChallengeUI: challengePromptFunc(func(ch easyconnect.Challenge) (string, error) {
		prompts++
		info, err := png.DecodeConfig(bytes.NewReader(ch.Image))
		if err != nil || info.Width != prompts || posts.Load() != 1 {
			t.Fatal("unexpected image or credential submission")
		}
		if prompts == 1 {
			return terminalAnswer(ch.Kind, "/refresh", nil)
		}
		return "answer", nil
	})}
	cfg.session, err = manager.acquire(path)
	if err != nil {
		t.Fatal(err)
	}
	defer cfg.session.release()
	if err = runConfigured(t.Context(), &cfg, path, io.Discard, false, func() {}); err != nil {
		t.Fatal(err)
	}
	if images.Load() != 2 || posts.Load() != 2 || prompts != 2 {
		t.Fatal("unexpected refresh count")
	}
}
