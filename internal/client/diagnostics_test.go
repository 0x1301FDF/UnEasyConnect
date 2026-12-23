package client

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDebugReport(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "private-session"})
		switch r.URL.Path {
		case "/passport/v1/public/authConfig":
			fmt.Fprint(w, `{"code":0,"data":{"csrfToken":"private-csrf","authServerInfoList":[{"authType":"auth/psw","loginDomain":"private-domain","loginUrl":"https://private-login/?ticket=private-ticket"}],"pubKeyExp":"65537","pubKey":"`+strings.Repeat("f", 512)+`","antiReplayRand":"private-nonce"}}`)
		case "/passport/v1/auth/psw":
			fmt.Fprint(w, `{"code":75500000,"message":"private-message"}`)
		default:
			t.Error("unexpected request")
		}
	}))
	defer srv.Close()
	path := writeConfig(t, fmt.Sprintf("vpn: {protocol: atrust, server: '%s', username: private-user, password: private-password}\nconnection: {tls: {verify: false}}\nnetwork: {mode: tun}\n", srv.URL))
	for _, cmd := range []string{"probe", "login"} {
		var out bytes.Buffer
		report := filepath.Join(t.TempDir(), "report.txt")
		args := []string{"debug", cmd, "-config", path, "-debug-log", report}
		err := Run(t.Context(), args, &out)
		if cmd == "probe" && (err != nil || !json.Valid(out.Bytes())) {
			t.Fatal(err, out.String())
		}
		if cmd == "login" && (err == nil || !strings.Contains(err.Error(), "75500000")) {
			t.Fatal(err)
		}
		data, err := os.ReadFile(report)
		if err != nil {
			t.Fatal(err)
		}
		s := string(data)
		for _, v := range []string{"[DEBUG] session=", "session.start", "protocol=atrust", "endpoint=public/authConfig", "status=200", "elapsed_ms=", "session.end"} {
			if !strings.Contains(s, v) {
				t.Fatal(v, s)
			}
		}
		if cmd == "login" && !strings.Contains(s, "endpoint=auth/psw code=75500000") {
			t.Fatal(s)
		}
		for _, v := range []string{"private-", path, "127.0.0.1", srv.URL} {
			if strings.Contains(s, v) {
				t.Fatal("report leaked private data")
			}
		}
		if Run(t.Context(), args, &out) == nil {
			t.Fatal("overwrote existing report")
		}
	}
}
