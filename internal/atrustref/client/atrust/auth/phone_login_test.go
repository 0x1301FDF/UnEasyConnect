package auth

import (
	"context"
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
	"time"

	"uneasyconnect/internal/atrustref/client/authchallenge"
	diag "uneasyconnect/internal/diagnostic"
)

func TestPhoneQRRadiusUsername(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	const name = "private-user@office"
	for _, tc := range []struct {
		scenario, confirmed, login, want string
	}{
		{"confirmed", name, "", name},
		{"login-response", "", "private-user", "private-user"},
		{"matching", name, name, name},
		{"after-auth-check", name, "", name},
		{"no-challenge", name, "private-other", ""},
		{"conflict", name, "private-other", ""},
		{"missing", "", "", ""},
		{"missing-after-auth-check", "", "", ""},
		{"rejected", name, "", ""},
		{"cancel-after-confirmation", name, "", ""},
	} {
		t.Run(tc.scenario, func(t *testing.T) {
			var challenges atomic.Int32
			gateway := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/passport/v1/public/authConfig":
					fmt.Fprintf(w, `{"code":0,"data":{"authServerInfoList":[{"authType":"auth/qrcode","loginDomain":"office"}],"pubKey":"%s","pubKeyExp":"65537","antiReplayRand":"nonce"}}`, key.N.Text(16))
				case "/passport/v1/public/qrcode":
					fmt.Fprint(w, "qr-image")
				case "/passport/v1/user/qrcodeAuthStatus":
					fmt.Fprintf(w, `{"code":0,"data":{"status":"confirmed","uuid":"id","username":%q}}`, tc.confirmed)
				case "/passport/v1/auth/qrcode":
					if tc.scenario == "cancel-after-confirmation" {
						t.Error("submitted a cancelled login")
					}
					if tc.scenario == "rejected" {
						fmt.Fprint(w, `{"code":123}`)
						return
					}
					if tc.scenario == "no-challenge" {
						http.SetCookie(w, &http.Cookie{Name: "sid", Value: "session", Path: "/"})
						fmt.Fprintf(w, `{"code":0,"data":{"username":%q}}`, tc.login)
						return
					}
					if strings.HasSuffix(tc.scenario, "after-auth-check") {
						fmt.Fprint(w, `{"code":0,"data":{"nextService":"auth/authCheck"}}`)
						return
					}
					fmt.Fprintf(w, `{"code":0,"data":{"username":%q,"nextService":"auth/challenge"}}`, tc.login)
				case "/passport/v1/auth/authCheck":
					fmt.Fprint(w, `{"code":0,"data":{"nextService":"auth/challenge"}}`)
				case "/passport/v1/auth/challenge":
					challenges.Add(1)
					var body struct{ Username, RadiusToken string }
					if r.Method != http.MethodPost || json.NewDecoder(r.Body).Decode(&body) != nil || body.Username != tc.want || body.RadiusToken == "" {
						t.Error("RADIUS challenge did not contain the verified QR username and token")
					}
					http.SetCookie(w, &http.Cookie{Name: "sid", Value: "session", Path: "/"})
					fmt.Fprint(w, `{"code":0}`)
				case "/passport/v1/user/onlineInfo":
					fmt.Fprint(w, `{"code":0,"data":{"username":"online-user"}}`)
				default:
					t.Error("unexpected endpoint", r.URL.Path)
				}
			}))
			defer gateway.Close()
			s := newTLSTestSession(gateway)
			defer s.Close()
			s.username = "private-previous"
			var trace strings.Builder
			s.ctx = diag.Start(diag.WithSink(t.Context(), func(line string) { trace.WriteString(line) }), "atrust")
			handler := authchallenge.HandlerFuncs{Code: func(ch authchallenge.CodeChallenge) (authchallenge.CodeResponse, error) {
				switch ch.Kind {
				case "qrcode":
					if err := ch.WaitForQR(nil); err != nil {
						t.Fatal(err)
					}
					if tc.scenario == "cancel-after-confirmation" {
						return authchallenge.CodeResponse{}, context.Canceled
					}
					return authchallenge.CodeResponse{Code: "确认"}, nil
				case authchallenge.CodeRadius:
					if tc.want == "" {
						t.Error("requested a token without a verified account")
					}
					return authchallenge.CodeResponse{Code: "private-token"}, nil
				default:
					t.Fatal("unexpected challenge")
					return authchallenge.CodeResponse{}, nil
				}
			}}
			result, err := s.Login(QRLogin{Domain: "office"}, LoginOptions{ChallengeHandler: handler})
			if tc.scenario == "no-challenge" {
				if err != nil || result.Username != "online-user" || challenges.Load() != 0 {
					t.Fatal("QR identity was required outside a RADIUS challenge", err)
				}
			} else if tc.want != "" {
				if err != nil || result.Username != "online-user" || challenges.Load() != 1 {
					t.Fatal("expected one completed RADIUS challenge", err)
				}
			} else if err == nil || challenges.Load() != 0 {
				t.Fatal("invalid QR login continued")
			}
			if s.qrLogin || s.username != "" || s.nextStep.Username != "" {
				t.Fatal("QR account persisted beyond the authentication chain")
			}
			if strings.Contains(trace.String()+fmt.Sprint(err), "private-") {
				t.Fatal("credential found in diagnostic output")
			}
		})
	}
}

func TestPhoneQRWait(t *testing.T) {
	for _, scenario := range []string{"success", "changed-uuid", "dismiss", "cancel", "expired"} {
		t.Run(scenario, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var polls, posts atomic.Int32
			gateway := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/passport/v1/public/qrcode":
					fmt.Fprint(w, "qr-image")
				case "/passport/v1/user/qrcodeAuthStatus":
					n := polls.Add(1)
					if r.Method != http.MethodGet || n > 4 {
						t.Error("unexpected poll")
						w.WriteHeader(400)
						return
					}
					status, uuid := "init", "original"
					switch scenario {
					case "success":
						status = []string{"init", "scanned", "scanned", "confirmed"}[n-1]
					case "changed-uuid":
						if n == 2 {
							status, uuid = "confirmed", "another"
						}
					case "cancel":
						cancel()
						<-r.Context().Done()
						return
					case "expired":
						status = "expired"
					}
					username := ""
					if status == "scanned" || uuid == "another" {
						username = "private-unconfirmed"
					}
					fmt.Fprintf(w, `{"code":0,"data":{"status":%q,"uuid":%q,"username":%q}}`, status, uuid, username)
				case "/passport/v1/auth/qrcode":
					if r.Method != http.MethodPost || polls.Load() != 4 {
						t.Error("premature submission")
					}
					posts.Add(1)
					fmt.Fprint(w, `{"code":0,"data":{"nextService":"auth/sms"}}`)
				default:
					t.Error(r.URL.Path)
				}
			}))
			defer gateway.Close()
			s := newTLSTestSession(gateway)
			var trace strings.Builder
			s.ctx = diag.Start(diag.WithSink(ctx, func(line string) { trace.WriteString(line) }), "atrust")
			scanned := 0
			s.challengeHandler = authchallenge.HandlerFuncs{Code: func(ch authchallenge.CodeChallenge) (authchallenge.CodeResponse, error) {
				if ch.Kind != "qrcode" || ch.WaitForQR == nil || string(ch.Image) != "qr-image" || polls.Load() != 0 {
					t.Fatal("expected QR display before polling")
				}
				if scenario == "dismiss" {
					return authchallenge.CodeResponse{}, context.Canceled
				}
				err := ch.WaitForQR(func() { scanned++ })
				if posts.Load() != 0 {
					t.Fatal("should only submit after the prompt closes")
				}
				return authchallenge.CodeResponse{Code: "确认"}, err
			}}
			err := (QRLogin{}).login(s, AuthInfo{})
			if s.username != "" || strings.Contains(trace.String(), "private-unconfirmed") {
				t.Fatal("retained or logged an unconfirmed account")
			}
			if scenario == "success" {
				if strings.Contains(trace.String(), qrStatusPath) || strings.Contains(trace.String(), "original") || !strings.Contains(trace.String(), "atrust.qrcode polls=4 result=ok") {
					t.Fatal("QR poll traces must be a single redacted summary")
				}
				if err != nil || scanned != 1 || polls.Load() != 4 || posts.Load() != 1 || s.nextStep.Service != "auth/sms" {
					t.Fatalf("scanned=%d polls=%d posts=%d err=%v", scanned, polls.Load(), posts.Load(), err)
				}
				return
			}
			if err == nil || posts.Load() != 0 || scenario == "dismiss" && polls.Load() != 0 {
				t.Fatal("expected rejection without login request")
			}
			if scenario == "cancel" && !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
		})
	}
}

func TestPhoneQRWaitTimeout(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer srv.Close()
	s := newTLSTestSession(srv)
	timeout := errors.New("expired")
	ctx, cancel := context.WithTimeoutCause(t.Context(), 100*time.Millisecond, timeout)
	defer cancel()
	if _, err := s.waitForQR(ctx, nil); !errors.Is(err, timeout) {
		t.Fatalf("did not cancel the in-flight status request: %v", err)
	}
}
