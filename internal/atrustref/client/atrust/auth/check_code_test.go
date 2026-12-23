package auth

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCaptchaDownloadFailures(t *testing.T) {
	for _, scenario := range []string{"status", "truncated", "empty", "oversize"} {
		t.Run(scenario, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch scenario {
				case "status":
					http.Error(w, "unavailable", http.StatusBadGateway)
				case "truncated":
					w.Header().Set("Content-Length", "1024")
					fmt.Fprint(w, "partial")
				case "oversize":
					w.Write(make([]byte, (4<<20)+1))
				case "empty":
					w.WriteHeader(http.StatusOK)
				}
			}))
			defer srv.Close()
			s := newTLSTestSession(srv)
			defer s.Close()
			if _, err := s.checkCode(); err == nil {
				t.Fatal("accepted invalid captcha response")
			}
		})
	}
}
