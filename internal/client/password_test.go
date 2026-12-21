package client

import (
	"bytes"
	"errors"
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
