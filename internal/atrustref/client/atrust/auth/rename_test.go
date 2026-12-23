package auth

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestRenameDuringPasswordChange(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, code, input       string
		rename, reject, invalid bool
	}{
		{"first", "75500402", "  new-login  ", true, false, false},
		{"optional", `"75500404"`, "new-login", true, false, false},
		{"ordinary", "75500401", "ignored", false, false, false},
		{"no-code", `""`, "ignored", false, false, false},
		{"empty", "75500402", "  ", true, false, true},
		{"invalid", "75500402", "test\nname", true, false, true},
		{"too-long", "75500402", strings.Repeat("x", 129), true, false, true},
		{"rejected", "75500404", "new-login", true, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.URL.Path != "/passport/v1/auth/modifyPwd" || r.Method != "POST" || r.ParseForm() != nil || r.PostForm.Get("newPassword") == "" || r.PostForm.Get("oldPassword") == "" {
					t.Error("invalid password change form")
				}
				if r.PostForm.Has("newUserName") != tc.rename || tc.rename && r.PostForm.Get("newUserName") != "new-login" {
					t.Error("unexpected account field")
				}
				if tc.reject {
					fmt.Fprint(w, `{"code":123}`)
					return
				}
				fmt.Fprint(w, `{"code":0}`)
			}))
			defer srv.Close()
			s := newTLSTestSession(srv)
			s.pubKey, s.pubKeyExp = key.N.Text(16), "65537"
			s.username = "old-login@test@office"
			var data authStepData
			if err := json.Unmarshal([]byte(fmt.Sprintf(`{"nextService":"auth/modifyPwd","antiReplayRand":"nonce","modifyPwdCode":%s,"modifyPwdMessage":"reset","pwdRulePrompt":"rules","pswStrategy":{"enablePswLength":{"enable":1,"value":"8"}}}`, tc.code)), &data); err != nil {
				t.Fatal(err)
			}
			saved := false
			s.passwordChange = &PasswordChange{Old: "old-password", Prompt: func(p PasswordPolicy) (string, string, error) {
				if p.Rename != tc.rename || p.MinLength != 8 || p.Message != "reset\nrules" {
					t.Fatalf("unexpected password policy %+v", p)
				}
				return tc.input, "new-password", nil
			}, Saved: func(user, pass string) {
				if tc.rename && user != "new-login" || !tc.rename && user != "" || pass != "new-password" {
					t.Error("incorrect credentials for persistence")
				}
				saved = true
			}}
			err := s.continueAuth(authStepFromData(data))
			wantCalls := int32(1)
			if tc.invalid {
				wantCalls = 0
			}
			if (tc.reject || tc.invalid) != errors.Is(err, ErrPasswordChange) || saved != (err == nil) || calls.Load() != wantCalls {
				t.Fatal(err, saved, calls.Load())
			}
			want := "old-login@test@office"
			if saved && tc.rename {
				want = "new-login@office"
			}
			if s.username != want {
				t.Fatal("session username no longer matches confirmed credentials")
			}
		})
	}
}
