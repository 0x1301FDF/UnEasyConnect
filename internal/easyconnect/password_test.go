package easyconnect

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestPasswordChangeFlow(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 1024)
	for _, tc := range []struct {
		name, response string
		wantErr        bool
	}{
		{"success", "<ErrorCode>1</ErrorCode><PswMask>0</PswMask>", false},
		{"policy rejected", "<ErrorCode>1</ErrorCode><PswMask>256</PswMask>", true},
		{"rejected", "<ErrorCode>0</ErrorCode>", true},
		{"malformed", "<ErrorCode>", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			posts := 0
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/por/login_auth.csp":
					fmt.Fprintf(w, "<Auth><TwfID>initial</TwfID><RSA_ENCRYPT_KEY>%x</RSA_ENCRYPT_KEY></Auth>", key.N)
				case "/por/login_psw.csp":
					fmt.Fprint(w, "<Auth><ErrorCode>1</ErrorCode><Result>0</Result><pwpErrorCode>417</pwpErrorCode><TwfID>pending</TwfID></Auth>")
				case "/por/perinfo.csp":
					cookie, e := r.Cookie("TWFID")
					if e != nil || cookie.Value != "pending" || r.URL.Query().Get("apitype") != "0" || r.URL.Query().Get("pwp_errorcode") != "417" || r.URL.Query().Get("apiversion") != "1" {
						t.Error("wrong policy session")
					}
					fmt.Fprint(w, "<Auth><ErrorCode>1</ErrorCode><TwfID>rotated</TwfID><FLAG_CHG_PSW>1</FLAG_CHG_PSW><MINLEN>6</MINLEN><PWD_MSG>Policy</PWD_MSG><CSRF_RAND_CODE>nonce</CSRF_RAND_CODE></Auth>")
				case "/por/changepwd.csp":
					posts++
					r.ParseForm()
					cookie, e := r.Cookie("TWFID")
					if e != nil || cookie.Value != "rotated" || r.Method != "POST" || r.URL.Query().Get("cknote") != "0" || r.URL.Query().Get("apiversion") != "1" || r.PostForm.Get("newpsw") != "A&b+123!" || r.PostForm.Get("apitype") != "0" || r.PostForm.Get("pripsw") != "Old&+123!" || r.PostForm.Get("svpn_req_randcode") != "nonce" {
						t.Error("wrong change request")
					}
					fmt.Fprint(w, "<Auth>"+tc.response+"</Auth>")
				default:
					t.Error("unexpected request")
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			c, e := New(Options{Server: server.URL, Dialer: &net.Dialer{}, Timeout: time.Second, Insecure: true})
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			var required *PasswordChangeRequired
			if e = c.Login(context.Background(), "user", "Old&+123!"); !errors.As(e, &required) || required.Code != 417 || c.session != "" {
				t.Fatal("missing isolated change state", e)
			}
			policy, e := c.PasswordPolicy(context.Background())
			if e != nil || policy.MinLength != 6 || policy.Message != "Policy" || c.session != "" {
				t.Fatal("bad policy", e)
			}
			e = c.ChangePassword(context.Background(), policy, "Old&+123!", "A&b+123!")
			if tc.name == "malformed" && (e == nil || !strings.Contains(e.Error(), "VPN response decode: HTTP 200")) {
				t.Fatalf("missing decode diagnosis: %v", e)
			}
			if (e != nil) != tc.wantErr {
				t.Fatalf("unexpected result %v", e)
			}
			if posts != 1 || c.session != "" || c.passwordSession != "" {
				t.Fatal("change retried or session retained")
			}
			if e = c.ChangePassword(context.Background(), policy, "Old&+123!", "again"); e == nil || posts != 1 {
				t.Fatal("repeated change allowed")
			}
		})
	}
}

func TestPasswordChangeHTTPDiagnostics(t *testing.T) {
	for _, tc := range []struct {
		name       string
		status     int
		body, want string
	}{
		{"server error", 503, "secret-password", "VPN HTTP status 503"},
		{"empty response", 200, "", "0 bytes"},
		{"html response", 200, "<html><body>secret-password<br></body></html>", "HTML body"},
		{"redirect", 302, "secret-password", "VPN redirects are not supported"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			posts := 0
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				posts++
				if tc.status == 302 {
					w.Header().Set("Location", "/somewhere?token=secret-password")
				}
				w.WriteHeader(tc.status)
				fmt.Fprint(w, tc.body)
			}))
			defer server.Close()
			c, err := New(Options{Server: server.URL, Dialer: &net.Dialer{}, Timeout: time.Second, Insecure: true})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			c.passwordSession = "pending"
			err = c.ChangePassword(context.Background(), PasswordPolicy{}, "original-secret", "secret-password")
			if err == nil || !strings.Contains(err.Error(), tc.want) || (strings.Contains(err.Error(), "secret-password") || strings.Contains(err.Error(), "original-secret")) {
				t.Fatalf("incorrect diagnostic: %v", err)
			}
			if posts != 1 || c.passwordSession != "" || c.session != "" {
				t.Fatal("request retried or session retained")
			}
		})
	}
}

func TestPasswordChangeRejectionDetails(t *testing.T) {
	for _, tc := range []struct{ response, want string }{
		{"<ErrorCode>20239</ErrorCode>", "ErrorCode=20239 (original password is incorrect)"},
		{"<ErrorCode>20246</ErrorCode><PswMask>256</PswMask>", "ErrorCode=20246 (new password must contain a special character), PswMask=256"},
		{"<ErrorCode>20241</ErrorCode>", "session has not passed password authentication"},
		{"<ErrorCode>99999</ErrorCode>", "ErrorCode=99999"},
		{"<ErrorCode>secret-password</ErrorCode>", "outcome unknown"},
		{"<ErrorCode>1</ErrorCode><PswMask>secret-password</PswMask>", "PswMask=invalid"},
		{"<ErrorCode>1</ErrorCode><PswMask>128</PswMask>", "PswMask=128"},
	} {
		t.Run(tc.want, func(t *testing.T) {
			posts := 0
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				posts++
				fmt.Fprint(w, "<Auth>"+tc.response+"<Message>secret-password</Message></Auth>")
			}))
			defer server.Close()
			c, err := New(Options{Server: server.URL, Dialer: &net.Dialer{}, Timeout: time.Second, Insecure: true})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			c.passwordSession = "pending"
			err = c.ChangePassword(context.Background(), PasswordPolicy{}, "original-secret", "secret-password")
			if err == nil || !strings.Contains(err.Error(), tc.want) || (strings.Contains(err.Error(), "secret-password") || strings.Contains(err.Error(), "original-secret")) {
				t.Fatalf("incorrect diagnostic: %v", err)
			}
			if posts != 1 {
				t.Fatal("unexpected retry")
			}
		})
	}
}

func TestPasswordPolicyRequiresUsableCSRF(t *testing.T) {
	for _, csrf := range []string{"", "-1"} {
		t.Run("csrf="+csrf, func(t *testing.T) {
			requests := 0
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests++
				if r.Method != "GET" || r.URL.Path != "/por/perinfo.csp" || r.URL.Query().Get("apitype") != "0" {
					t.Error("unexpected policy request")
				}
				fmt.Fprintf(w, "<Auth><ErrorCode>1</ErrorCode><FLAG_CHG_PSW>1</FLAG_CHG_PSW><CSRF_RAND_CODE>%s</CSRF_RAND_CODE></Auth>", csrf)
			}))
			defer server.Close()
			c, err := New(Options{Server: server.URL, Dialer: &net.Dialer{}, Timeout: time.Second, Insecure: true})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			c.passwordSession = "pending"
			c.passwordCode = 417
			_, err = c.PasswordPolicy(context.Background())
			if err == nil || !strings.Contains(err.Error(), "CSRF") || requests != 1 || c.session != "" {
				t.Fatalf("invalid CSRF accepted: %v", err)
			}
		})
	}
}
