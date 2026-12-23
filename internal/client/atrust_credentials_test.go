package client

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"uneasyconnect/internal/easyconnect"
)

func TestTerminalPhoneQR(t *testing.T) {
	for _, result := range []error{nil, context.Canceled, context.DeadlineExceeded} {
		var out bytes.Buffer
		answer, err := waitForPhoneApproval(easyconnect.Challenge{Kind: "qrcode", WaitForQR: func(scanned func()) error {
			if !strings.Contains(out.String(), "请用手机扫码") {
				t.Error("missing hint before polling")
			}
			scanned()
			return result
		}}, &out)
		if !errors.Is(err, result) || (answer == "确认") != (result == nil) || !strings.Contains(out.String(), "扫码成功") || strings.Contains(out.String(), "输入") {
			t.Fatal(answer, err, out.String())
		}
	}
}

func TestTerminalCredentials(t *testing.T) {
	var out bytes.Buffer
	input := []string{" ", "mistake", "other", " next-user ", "next-user", "short", "new-password", "new-password"}
	req := PasswordRequest{Rename: true, old: "previous", MinLength: 8}
	result, err := promptCredentials(req, func(string) (string, error) {
		v := input[0]
		input = input[1:]
		return v, nil
	}, &out)
	if err != nil || result.Username != "next-user" || result.Password != "new-password" || len(input) != 0 {
		t.Fatal("incorrect new credentials", err)
	}
	if strings.Contains(out.String(), "next-user") || strings.Contains(out.String(), "new-password") || !strings.Contains(out.String(), "两次输入的账号名不一致") {
		t.Fatal("unsafe or missing username/password prompts")
	}
	if _, err := promptCredentials(req, func(string) (string, error) { return "", nil }, &out); !errors.Is(err, context.Canceled) {
		t.Fatal("empty username should cancel")
	}
}

func TestATrustCredentialsSavedTogether(t *testing.T) {
	t.Setenv("OLD_NAME", "old-login")
	t.Setenv("OLD_PASSWORD", "old-password")
	for _, mode := range []string{"literal", "external-user", "external-password", "external-both", "conflict"} {
		t.Run(mode, func(t *testing.T) {
			externalUser := mode == "external-user" || mode == "external-both"
			externalPass := mode == "external-password" || mode == "external-both"
			user, pass := "old-login", "old-password"
			if externalUser {
				user = "{env: OLD_NAME}"
			}
			if externalPass {
				pass = "{env: OLD_PASSWORD}"
			}
			data := "vpn:\n  protocol: atrust\n  server: https://vpn.example\n  username: " + user + "\n  password: " + pass + " # keep\nnetwork: {mode: web}\n"
			path := writeConfig(t, data)
			cfg, err := loadConfig(path)
			if err != nil {
				t.Fatal(err)
			}
			if err = cfg.loginValues(t.Context()); err != nil {
				t.Fatal(err)
			}
			if mode == "conflict" {
				data += "# another edit\n"
				if err := os.WriteFile(path, []byte(data), 0600); err != nil {
					t.Fatal(err)
				}
			}
			cfg.credentialsChanged("next-user", "new-password")
			if err = cfg.loginValues(t.Context()); err != nil || cfg.Username != "next-user" || cfg.Password != "new-password" {
				t.Fatal("reconnect used stale credentials", err)
			}
			saved, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if mode == "conflict" {
				if string(saved) != data {
					t.Fatal("partial overwrite")
				}
				return
			}
			if !bytes.Contains(saved, []byte("# keep")) || bytes.Contains(saved, []byte("next-user")) == externalUser || bytes.Contains(saved, []byte("new-password")) == externalPass {
				t.Fatal("unexpected credentials written")
			}
			f, err := OpenProfile(path)
			if err != nil || (f.Sources["vpn.username"].Env == "OLD_NAME") != externalUser || (f.Sources["vpn.password"].Env == "OLD_PASSWORD") != externalPass || cfg.revision != f.revision {
				t.Fatal("external references or revision changed", err)
			}
		})
	}
}
