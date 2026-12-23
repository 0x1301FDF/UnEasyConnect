package atrust

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"github.com/pquerna/otp/totp"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
	"uneasyconnect/internal/easyconnect"
)

func TestProbeCertificatePolicy(t *testing.T) {
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"code":0,"data":{"authServerInfoList":[{"authType":"auth/psw","loginDomain":"test"}]}}`))
	}))
	defer s.Close()
	for _, trust := range []bool{false, true} {
		pool := x509.NewCertPool()
		if trust {
			pool.AddCert(s.Certificate())
		}
		c, err := New(easyconnect.Options{Server: s.URL, Dialer: &net.Dialer{}, Timeout: time.Second, RootCAs: pool}, "")
		if err != nil {
			t.Fatal(err)
		}
		_, err = c.Probe(context.Background())
		c.Close()
		if trust && err != nil {
			t.Fatal(err)
		}
		if !trust && err == nil {
			t.Fatal("untrusted certificate accepted")
		}
	}
}

func TestLoginTOTP(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, secret, step string }{
		{"manual", "", `"nextService":"auth/totp"`},
		{"listOnly", "", `"nextServiceList":[{"authType":"auth/token","subType":"totp"}]`},
		{"automatic", "JBSWY3DPEHPK3PXP", `"nextService":"auth/token","nextServiceList":[{"authType":"auth/token","subType":"totp"}]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/passport/v1/public/authConfig":
					fmt.Fprintf(w, `{"code":0,"data":{"pubKey":"%x","pubKeyExp":"65537","authServerInfoList":[{"authType":"auth/psw","loginDomain":"test"}]}}`, key.N)
				case "/passport/v1/auth/psw":
					fmt.Fprintf(w, `{"code":0,"data":{"ticket":"ticket",%s}}`, tc.step)
				case "/controller/v1/public/reportEnv":
					fmt.Fprint(w, `{"code":0}`)
				case "/passport/v1/auth/token":
					var body struct {
						TOTPToken         string
						SkipSecondaryAuth int
					}
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
						t.Error(err)
					}
					if body.SkipSecondaryAuth != 0 || (tc.secret == "" && body.TOTPToken != "012345") || (tc.secret != "" && !totp.Validate(body.TOTPToken, tc.secret)) {
						t.Error("unexpected token submission")
					}
					http.SetCookie(w, &http.Cookie{Name: "sid", Value: "verified", Path: "/"})
					fmt.Fprint(w, `{"code":0}`)
				case "/passport/v1/user/onlineInfo":
					fmt.Fprint(w, `{"code":0,"data":{"username":"demo"}}`)
				default:
					t.Errorf("unexpected path %s", r.URL.Path)
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			pool := x509.NewCertPool()
			pool.AddCert(server.Certificate())
			c, err := New(easyconnect.Options{Server: server.URL, Dialer: &net.Dialer{}, RootCAs: pool, Timeout: time.Second, TOTPSecret: tc.secret, ChallengeHandler: func(ctx context.Context, ch easyconnect.Challenge) (string, error) {
				if tc.secret != "" || ch.Kind != "totp" {
					t.Error("unexpected prompt")
				}
				return " 012345 ", nil
			}}, "test")
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if err = c.Login(t.Context(), "demo", "password"); err != nil {
				t.Fatal(err)
			}
			if c.login.SID != "verified" {
				t.Fatal("missing authenticated session")
			}
		})
	}
}
