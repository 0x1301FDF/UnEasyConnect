package auth

import (
	"context"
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
					fmt.Fprintf(w, `{"code":0,"data":{"status":%q,"uuid":%q}}`, status, uuid)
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
	if err := s.waitForQR(ctx, nil); !errors.Is(err, timeout) {
		t.Fatalf("did not cancel the in-flight status request: %v", err)
	}
}
