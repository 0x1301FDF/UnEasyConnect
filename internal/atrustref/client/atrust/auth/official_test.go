package auth

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"image/png"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"uneasyconnect/internal/atrustref/client/authchallenge"
	"uneasyconnect/internal/easyconnect"
)

func TestAuthCheckRetryPolicy(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		code, failures, want int
		message              string
		ok                   bool
	}{
		{"recover", 75500000, 3, 4, "failed in concurrency login", true},
		{"limit", 75500000, 5, 4, "failed in concurrency login", false},
		{"other message", 75500000, 1, 1, "license", false},
		{"other code", 75500001, 1, 1, "failed in concurrency login", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" || r.URL.Path != "/passport/v1/auth/authCheck" {
					t.Error("unexpected retry target")
				}
				if int(calls.Add(1)) <= tc.failures {
					fmt.Fprintf(w, `{"code":%d,"message":%q}`, tc.code, tc.message)
					return
				}
				fmt.Fprint(w, `{"code":0}`)
			}))
			defer srv.Close()
			s := newTLSTestSession(srv)
			defer s.Close()
			_, err := s.authCheck()
			if (err == nil) != tc.ok || int(calls.Load()) != tc.want {
				t.Fatal(calls.Load(), err)
			}
		})
	}
}

func TestOfficialStepOrder(t *testing.T) {
	var reports, checks atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/passport/v1/auth/psw", "/passport/v1/auth/smsCheckCode":
			fmt.Fprint(w, `{"code":0,"data":{"env":{"need":false},"nextService":"auth/authCheck"}}`)
		case "/passport/v1/auth/authCheck":
			fmt.Fprint(w, `{"code":0,"data":{"env":{"need":1},"ticket":"second","nextService":"auth/accessCheck"}}`)
		case "/controller/v1/public/reportEnv":
			var body struct{ Ticket string }
			if json.NewDecoder(r.Body).Decode(&body) != nil || body.Ticket != "second" {
				t.Error("wrong ticket")
			}
			reports.Add(1)
			fmt.Fprint(w, `{"code":0}`)
		case "/passport/v1/auth/accessCheck":
			var body struct{ Rnd int64 }
			if r.Method != "POST" || json.NewDecoder(r.Body).Decode(&body) != nil || body.Rnd <= 0 || reports.Load() != checks.Add(1) {
				t.Error("bad access check")
			}
			fmt.Fprint(w, `{"code":0}`)
		default:
			t.Error(r.URL.Path)
		}
	}))
	defer srv.Close()
	s := newTLSTestSession(srv)
	defer s.Close()
	for _, path := range []string{"auth/psw", "auth/smsCheckCode"} {
		if _, err := s.primaryStep(path, map[string]any{}); err != nil {
			t.Fatal(err)
		}
		if err := s.continueAuth(s.nextStep); err != nil {
			t.Fatal(err)
		}
	}
	if reports.Load() != 2 || checks.Load() != 2 {
		t.Fatal("wrong step count")
	}
	if err := s.continueAuth(authStep{ReportEnv: true}); err == nil {
		t.Error("missing ticket accepted")
	}
}

func TestAccessCheckRejectsHTTPFailure(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		http.Error(w, "not JSON", 405)
	}))
	defer srv.Close()
	s := newTLSTestSession(srv)
	defer s.Close()
	_, err := s.accessCheck()
	var status *easyconnect.HTTPStatusError
	if !errors.As(err, &status) || status.Status != 405 || calls.Load() != 1 {
		t.Fatal(err)
	}
}

func TestEnhancedTaskAndTOTP(t *testing.T) {
	var posted atomic.Bool
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/passport/v1/auth/bindAuthDevice":
			fmt.Fprint(w, `{"code":73700001,"data":{"params":{"taskId":"job"}}}`)
		case "/passport/v1/user/preEnhancedAuth":
			var body struct{ TaskID string }
			if r.Method != "POST" || json.NewDecoder(r.Body).Decode(&body) != nil || body.TaskID != "job" {
				t.Error("wrong pre-auth")
			}
			fmt.Fprint(w, `{"code":0,"data":{"nextService":"auth/token","subtype":"totp","authId":"totp-id","actionType":"prevEffect"}}`)
		case "/passport/v1/user/totpInfo":
			if r.Method != "GET" || r.URL.Query().Get("authId") != "totp-id" {
				t.Error("wrong TOTP lookup")
			}
			fmt.Fprint(w, `{"code":0,"data":{"authPrepareConf":{"action":"auth"}}}`)
		case "/passport/v1/auth/token":
			var body struct {
				TaskID, AuthID, TOTPToken string
				IsPrevEffect              bool
			}
			if json.NewDecoder(r.Body).Decode(&body) != nil || body.TaskID != "job" || body.AuthID != "totp-id" || !body.IsPrevEffect || body.TOTPToken != "123456" {
				t.Error("wrong task context")
			}
			posted.Store(true)
			fmt.Fprint(w, `{"code":0}`)
		default:
			t.Error(r.URL.Path)
		}
	}))
	defer srv.Close()
	s := newTLSTestSession(srv)
	defer s.Close()
	s.challengeHandler = authchallenge.HandlerFuncs{Code: func(ch authchallenge.CodeChallenge) (authchallenge.CodeResponse, error) {
		return authchallenge.CodeResponse{Code: "123456"}, nil
	}}
	if err := s.continueAuth(authStep{Service: "auth/bindAuthDevice"}); err != nil || !posted.Load() {
		t.Fatal(err)
	}
}

func TestTOTPBinding(t *testing.T) {
	for _, mode := range []string{"first", "rebind", "background", "invalid", "denied"} {
		t.Run(mode, func(t *testing.T) {
			var posts atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/passport/v1/user/totpInfo":
					if mode == "rebind" && posts.Load() == 0 || mode == "denied" {
						fmt.Fprintf(w, `{"code":0,"data":{"authPrepareConf":{"action":"auth","allowRebind":%t}}}`, mode == "rebind")
						return
					}
					action := "binding"
					if mode == "rebind" {
						action = "rebinding"
						if r.URL.Query().Get("authId") != "original" {
							t.Error("lost authId")
						}
					}
					secret := "JBSWY3DPEHPK3PXP"
					if mode == "invalid" {
						secret = "invalid-secret"
					}
					fmt.Fprintf(w, `{"code":0,"data":{"authPrepareConf":{"action":%q,"issuer":"Demo","username":"tester","secret":%q,"digits":"6","period":30}}}`, action, secret)
				case "/passport/v1/auth/token":
					var body struct{ Action, TOTPToken string }
					if json.NewDecoder(r.Body).Decode(&body) != nil {
						t.Error("bad body")
					}
					if posts.Add(1) == 1 && mode == "rebind" {
						if body.Action != "rebinding" || body.TOTPToken != "" {
							t.Error("bad rebind")
						}
						fmt.Fprint(w, `{"code":0,"data":{"nextService":"auth/token","subtype":"totp"}}`)
						return
					}
					if body.Action != "auth" || body.TOTPToken != "123456" {
						t.Error("bad OTP submission")
					}
					fmt.Fprint(w, `{"code":0}`)
				default:
					t.Error(r.URL.Path)
				}
			}))
			defer srv.Close()
			s := newTLSTestSession(srv)
			defer s.Close()
			s.nonInteractive = mode == "background"
			if mode == "first" || s.nonInteractive {
				s.totpSecret = "JBSWY3DPEHPK3PXP"
			}
			s.challengeHandler = authchallenge.HandlerFuncs{Code: func(ch authchallenge.CodeChallenge) (authchallenge.CodeResponse, error) {
				if ch.Kind == authchallenge.CodeTOTP {
					if ch.CanRebindTOTP != (mode == "rebind") {
						t.Fatal("incorrect rebind permission")
					}
					return authchallenge.CodeResponse{Code: "/rebind"}, nil
				}
				if _, err := png.Decode(bytes.NewReader(ch.Image)); err != nil || ch.Kind != authchallenge.CodeBindTOTP || s.nonInteractive {
					t.Fatal("bad enrollment prompt")
				}
				return authchallenge.CodeResponse{Code: "123456"}, nil
			}}
			err := s.continueAuth(authStep{Service: "auth/totp", AuthID: "original"})
			want := map[string]int32{"first": 1, "rebind": 2}[mode]
			if posts.Load() != want || (err == nil) != (want > 0) || err != nil && strings.Contains(err.Error(), "invalid-secret") {
				t.Fatal(posts.Load(), err)
			}
		})
	}
}
