package client

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPrivateTopsecConfigParity(t *testing.T) {
	a, b := os.Getenv("TOPSEC_COMPARE_ORIGINAL"), os.Getenv("TOPSEC_COMPARE_CLI")
	if a == "" || b == "" {
		t.Skip("private config comparison not requested")
	}
	raw, err := os.ReadFile(a)
	if err != nil {
		t.Fatal(err)
	}
	var original struct{ Server, Username, Password string }
	if json.Unmarshal(raw, &original) != nil {
		t.Fatal("invalid original config")
	}
	cfg, err := loadConfig(b)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server != original.Server {
		t.Error("server differs")
	}
	if cfg.Username != original.Username {
		t.Error("username differs")
	}
	if cfg.Password != original.Password {
		t.Error("password differs")
	}
}

func TestTopsecCLILoginEncoding(t *testing.T) {
	fixture, err := os.ReadFile("../../internal/topsec/testdata/auth_param.txt")
	if err != nil {
		t.Fatal(err)
	}
	policy := strings.ReplaceAll(strings.ReplaceAll(string(fixture), `auth_protocol:"1"`, `auth_protocol:"0"`), `data_protocol:"1"`, `data_protocol:"0"`)
	posts := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/vone/login/auth_param":
			io.WriteString(w, policy)
		case "/":
			io.WriteString(w, "portal")
		case "/vone/login/logout":
			io.WriteString(w, `{"Ret":0}`)
		case "/vone/login/user_pswd":
			posts++
			r.ParseForm()
			user, e1 := base64.StdEncoding.DecodeString(r.Form.Get("U"))
			password, e2 := base64.StdEncoding.DecodeString(r.Form.Get("P"))
			identity, e3 := base64.StdEncoding.DecodeString(r.Form.Get("S_CODE"))
			if e1 != nil || e2 != nil || string(user) != "test_User" || string(password) != "Test#123+&" || e3 != nil || len(identity) != 16 {
				t.Error("CLI changed authentication values")
			}
			io.WriteString(w, `{"Ret":0,"user_param":{"topafasfasfassession_id":"test-session"}}`)
		default:
			t.Error("unexpected path")
		}
	}))
	defer server.Close()
	cfg := map[string]any{
		"vpn":        map[string]any{"protocol": "topsec", "server": server.URL, "username": "test_User", "password": "Test#123+&"},
		"connection": map[string]any{"timeout": "1s", "tls": map[string]any{"verify": false}},
		"network":    map[string]any{"mode": "tun"},
	}
	raw, _ := json.Marshal(cfg)
	path := filepath.Join(t.TempDir(), "config.json")
	os.WriteFile(path, raw, 0600)
	if err := Run(context.Background(), []string{"debug", "login", "-config", path}, io.Discard); err != nil {
		t.Fatal(err)
	}
	if posts != 1 {
		t.Fatal("unexpected credential retry")
	}
}
