package topsec

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
	"uneasyconnect/internal/easyconnect"
)

func TestLogoutUsesNativeStatusHeader(t *testing.T) {
	calls := 0
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		cookie, err := r.Cookie("topafasfasfassession_id")
		if err != nil || cookie.Value != "private-session" || r.URL.Path != "/vone/login/logout" || r.Method != "POST" {
			t.Error("invalid logout request")
		}
		w.Header().Set("X-sv-ret", "0")
		w.Write([]byte("logged out"))
	}))
	defer s.Close()
	c, err := New(easyconnect.Options{Server: s.URL, Dialer: &net.Dialer{}, Timeout: time.Second, Insecure: true})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.authEndpoint, _ = url.Parse(s.URL)
	c.authHTTP = c.http
	c.session = "private-session"
	c.loginInfo = []byte("private config")
	if err = c.Logout(context.Background()); err != nil {
		t.Fatal(err)
	}
	if c.session != "" || c.loginInfo != nil {
		t.Fatal("session retained after logout")
	}
	if err = c.Logout(context.Background()); err != nil || calls != 1 {
		t.Fatal("logout retried after success")
	}
}
