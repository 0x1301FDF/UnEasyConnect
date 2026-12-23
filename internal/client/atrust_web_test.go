package client

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"github.com/boombuler/barcode"
	"github.com/boombuler/barcode/qr"
	"image/png"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestWebOnlyATrust(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/passport/v1/public/authConfig":
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "demo", Path: "/"})
			fmt.Fprint(w, `{"code":0,"data":{"isLogin":1,"authServerInfoList":[{"authType":"auth/psw","loginDomain":"office"}]}}`)
		case "/passport/v1/user/onlineInfo":
			fmt.Fprint(w, `{"code":0,"data":{"username":"demo"}}`)
		case "/passport/v1/user/logout":
			fmt.Fprint(w, `{"code":0}`)
		case "/controller/v1/user/clientResource":
			fmt.Fprint(w, `{"code":0,"data":{"appList":{"data":{"appInfo":[{"apps":[{"accessModel":"WEB","name":"Site","accessAddress":"https://site.test/?token=hidden"}]}]}}}}`)
		default:
			t.Error("unexpected tunnel request", r.URL.Path)
		}
	}))
	defer srv.Close()
	path := writeConfig(t, fmt.Sprintf("vpn: {protocol: atrust, server: '%s', username: demo, password: sample}\nconnection: {tls: {verify: false}}\nnetwork: {mode: web}\n", srv.URL))
	var out bytes.Buffer
	if err := Run(t.Context(), []string{"debug", "apps", "-config", path}, &out); err != nil || !strings.Contains(out.String(), "site.test") || strings.Contains(out.String(), "hidden") {
		t.Fatal(err, out.String())
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var got []WebApplication
	manager := Manager{OnWebApps: func(_ string, apps []WebApplication) { got = apps }}
	if err := manager.Connect(ctx, path, &out, func(ready bool, _ string) {
		if ready {
			cancel()
		}
	}); err != nil || len(got) != 1 || got[0].Address != "https://site.test/" {
		t.Fatal(err, got)
	}
}

func TestTerminalGatewayQR(t *testing.T) {
	code, err := qr.Encode("demo", qr.M, qr.Auto)
	if err != nil {
		t.Fatal(err)
	}
	var original, scaled, expected, got bytes.Buffer
	if err := png.Encode(&original, code); err != nil {
		t.Fatal(err)
	}
	n := code.Bounds().Dx() * 8
	large, err := barcode.Scale(code, n, n)
	if err != nil {
		t.Fatal(err)
	}
	if err := png.Encode(&scaled, large); err != nil {
		t.Fatal(err)
	}
	if err := printGatewayQR(&expected, original.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err := printGatewayQR(&got, scaled.Bytes()); err != nil || got.String() != expected.String() {
		t.Fatal("scaled QR modules changed", err)
	}
}

func TestATrustPasswordSavedAfterGatewayConfirmation(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/passport/v1/public/authConfig":
			fmt.Fprintf(w, `{"code":0,"data":{"pubKey":"%x","pubKeyExp":"65537","antiReplayRand":"nonce","authServerInfoList":[{"authType":"auth/psw","loginDomain":"office"}]}}`, key.N)
		case "/passport/v1/auth/psw":
			fmt.Fprint(w, `{"code":0,"data":{"nextService":"auth/modifyPwd"}}`)
		case "/passport/v1/auth/modifyPwd":
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "demo", Path: "/"})
			fmt.Fprint(w, `{"code":0,"data":{"nextService":"auth/authCheck"}}`)
		case "/passport/v1/auth/authCheck", "/passport/v1/user/logout":
			fmt.Fprint(w, `{"code":0}`)
		case "/passport/v1/user/onlineInfo":
			fmt.Fprint(w, `{"code":0,"data":{"username":"admin"}}`)
		default:
			t.Error(r.URL.Path)
		}
	}))
	defer srv.Close()
	path := writeConfig(t, fmt.Sprintf("vpn: {protocol: atrust, server: '%s', username: admin, password: old-password}\nconnection: {tls: {verify: false}}\nnetwork: {mode: tun}\n", srv.URL))
	cfg, err := loadCommandConfig(path, "login", "", false)
	if err != nil {
		t.Fatal(err)
	}
	ui := &topsecPasswordUI{}
	m := Manager{ChallengeUI: challengePromptFunc(nil)}
	cfg.session, err = m.acquire(path)
	if err != nil {
		t.Fatal(err)
	}
	defer cfg.session.release()
	cfg.passwordUI = ui
	if err := runConfigured(t.Context(), &cfg, path, &bytes.Buffer{}, false, func() {}); err != nil {
		t.Fatal(err)
	}
	updated, err := loadConfig(path)
	if err != nil || updated.Password != "new-password" || !ui.saved || ui.prompts != 1 {
		t.Fatal(err, ui)
	}
}
