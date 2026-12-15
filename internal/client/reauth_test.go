package client

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"uneasyconnect/internal/easyconnect"
)

func TestReauthenticationUsesFreshHTTPSState(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	for _, next := range []string{"success", "rejected", "sms", "captcha"} {
		t.Run(next, func(t *testing.T) {
			var preauth, posts, sms atomic.Int32
			gateway := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/por/login_auth.csp":
					n := preauth.Add(1)
					if _, err := r.Cookie("TWFID"); err == nil {
						t.Error("re-login reused old session cookie")
					}
					captcha := "0"
					if n == 2 && next == "captcha" {
						captcha = "1"
					}
					fmt.Fprintf(w, "<Auth><TwfID>session-%d</TwfID><RSA_ENCRYPT_KEY>%x</RSA_ENCRYPT_KEY><RndImg>%s</RndImg></Auth>", n, key.N, captcha)
				case "/por/login_psw.csp":
					n := posts.Add(1)
					cookie, err := r.Cookie("TWFID")
					if err != nil || cookie.Value != fmt.Sprintf("session-%d", n) {
						t.Error("wrong preauth cookie")
					}
					if n == 2 && next == "rejected" {
						fmt.Fprint(w, "<Auth><Result>0</Result></Auth>")
						return
					}
					if n == 2 && next == "sms" {
						fmt.Fprint(w, "<Auth><NextAuth>2</NextAuth></Auth>")
						return
					}
					fmt.Fprint(w, "<Auth><Result>1</Result><NextAuth>-1</NextAuth></Auth>")
				case "/por/login_sms.csp":
					sms.Add(1)
					t.Error("automatic recovery sent SMS")
				default:
					t.Error("unexpected request", r.URL.Path)
				}
			}))
			defer gateway.Close()
			cfg := &Config{Protocol: "easyconnect", Mode: "login", Outbound: "direct", Server: gateway.URL, Username: "test", Password: "secret", Timeout: "1s", Insecure: true}
			attempts := 0
			err = superviseSessions(context.Background(), true, io.Discard, func(ctx context.Context, reconnecting bool, ready func()) error {
				attempts++
				if attempts > 2 {
					t.Fatal("authentication denial or MFA retried")
				}
				err := runConfigured(ctx, cfg, "", io.Discard, reconnecting, ready)
				if err == nil && attempts == 1 {
					return easyconnect.ErrSessionExpired
				}
				return err
			}, func(context.Context, time.Duration) error { return nil }, time.Now)
			if attempts != 2 || preauth.Load() != 2 || sms.Load() != 0 || (err == nil) != (next == "success") {
				t.Fatalf("attempts=%d preauth=%d sms=%d err=%v", attempts, preauth.Load(), sms.Load(), err)
			}
		})
	}
}

func TestCancelDuringReauthentication(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var requests atomic.Int32
	gateway := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { requests.Add(1); cancel(); <-r.Context().Done() }))
	defer gateway.Close()
	cfg := &Config{Protocol: "easyconnect", Mode: "login", Outbound: "direct", Server: gateway.URL, Username: "test", Password: "secret", Timeout: "5s", Insecure: true}
	err := runReconnect(ctx, true, io.Discard, func(ctx context.Context, _ bool, ready func()) error {
		return runConfigured(ctx, cfg, "", io.Discard, true, ready)
	})
	if err != nil || requests.Load() != 1 {
		t.Fatalf("%v %d", err, requests.Load())
	}
}

func TestChallengeCancellationIsTerminal(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := authenticationChallenge(ctx, easyconnect.Challenge{Kind: "totp"})
	if err == nil || retrySession(err) || !strings.Contains(err.Error(), "canceled") {
		t.Fatal(err)
	}
}
