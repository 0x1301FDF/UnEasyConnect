package auth

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestExternalTOTP(t *testing.T) {
	var ready, posted atomic.Bool
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/passport/v1/user/totpInfo":
			ready.Store(true)
			fmt.Fprint(w, `{"code":0,"data":{"authPrepareConf":{"action":"auth"}}}`)
		case "/passport/v1/auth/token":
			var body struct{ TOTPToken string }
			if json.NewDecoder(r.Body).Decode(&body) != nil || body.TOTPToken != "012345" {
				t.Error("wrong token")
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
	s.nonInteractive = true
	s.totpProvider = func(ctx context.Context) (string, error) {
		if !ready.Load() {
			t.Error("early read")
		}
		return "012345", ctx.Err()
	}
	if err := s.continueAuth(authStep{Service: "auth/totp", AuthID: "example"}); err != nil || !posted.Load() {
		t.Fatal(err)
	}
}
