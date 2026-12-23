package client

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"uneasyconnect/internal/easyconnect"
)

func TestPromptNewPassword(t *testing.T) {
	for _, tc := range []struct {
		name  string
		input []string
		want  string
		fail  bool
	}{
		{"match", []string{"New!123", "New!123"}, "New!123", false},
		{"retry mismatch", []string{"New!123", "different", "Next!123", "Next!123"}, "Next!123", false},
		{"short and old", []string{"a", "Old!123", "New!123", "New!123"}, "New!123", false},
		{"cancel confirmation", []string{"New!123", ""}, "", true},
		{"cancel", []string{""}, "", true},
		{"EOF", nil, "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			i := 0
			got, err := promptNewPassword(easyconnect.PasswordPolicy{MinLength: 6}, "Old!123", func(string) (string, error) {
				if i >= len(tc.input) {
					return "", errors.New("EOF")
				}
				s := tc.input[i]
				i++
				return s, nil
			}, &out)
			if !strings.Contains(out.String(), "至少需要 6 个字符") {
				t.Fatal("missing minimum length")
			}
			if got != tc.want || (err != nil) != tc.fail {
				t.Fatal("wrong prompt result")
			}
			for _, secret := range tc.input {
				if len(secret) > 3 && strings.Contains(out.String(), secret) {
					t.Fatal("password exposed")
				}
			}
		})
	}
}
func TestPolicyText(t *testing.T) {
	if got := policyText("hello\x1b\x00\\nworld"); got != "hello\nworld" {
		t.Fatalf("unsafe text %q", got)
	}
}

func TestCLIPasswordSave(t *testing.T) {
	t.Chdir(t.TempDir())
	path := filepath.Join(".", "vpn.yaml")
	original := strings.Replace(minimalConfig, "'secret#test'", "'secret#test' # keep comment\n  totp_secret: JBSWY3DPEHPK3PXP", 1)
	if err := os.WriteFile(path, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, password := range []string{"new: # '密码!", "012345", "true"} {
		cfg.passwordChanged(password)
		saved, err := loadConfig(path)
		if err != nil || cfg.Password != password || saved.Password != password || saved.revision != cfg.revision || saved.TOTPSecret != "JBSWY3DPEHPK3PXP" {
			t.Fatal("password did not round trip", err)
		}
		b, err := os.ReadFile(path)
		if err != nil || !bytes.Contains(b, []byte("# keep comment")) || bytes.Contains(b, []byte("connection:")) {
			t.Fatal("lost comments or added defaults", err)
		}
	}
}

func TestCLIPasswordSaveFailures(t *testing.T) {
	for _, mode := range []string{"conflict", "read-only", "removed"} {
		t.Run(mode, func(t *testing.T) {
			path := writeConfig(t, minimalConfig)
			cfg, err := loadConfig(path)
			if err != nil {
				t.Fatal(err)
			}
			want := minimalConfig
			switch mode {
			case "conflict":
				want += "# independent edit\n"
				err = os.WriteFile(path, []byte(want), 0600)
			case "read-only":
				err = os.Chmod(path, 0400)
			case "removed":
				err = os.Remove(path)
			}
			if err != nil {
				t.Fatal(err)
			}
			cfg.passwordChanged("new-password")
			if cfg.Password != "new-password" {
				t.Fatal("new login password lost")
			}
			b, err := os.ReadFile(path)
			if mode == "removed" {
				if !os.IsNotExist(err) {
					t.Fatal("deleted profile recreated")
				}
			} else if err != nil || string(b) != want {
				t.Fatal("overwrote profile", err)
			}
		})
	}
}
