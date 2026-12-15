package topsec

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
	"uneasyconnect/internal/easyconnect"
)

func TestLoginResponse(t *testing.T) {
	for _, b := range []string{`{}`, `{"Ret":null}`, `{"Ret":0}`, `{"Ret":"0"}`, `{"Ret":0,"topafasfasfassession_id":"a","user_param":{"topafasfasfassession_id":"b"}}`} {
		if _, e := parseLoginResponse([]byte(b), nil); e == nil {
			t.Fatal("accepted invalid success")
		}
	}
	s, e := parseLoginResponse([]byte(`{"Ret":0,"user_param":{"topafasfasfassession_id":"test-session"}}`), nil)
	if e != nil || s != "test-session" {
		t.Fatal(s, e)
	}
	s, e = parseLoginResponse([]byte(`{"Ret":0}`), []*http.Cookie{{Name: "topafasfasfassession_id", Value: "test-session"}})
	if e != nil || s != "test-session" {
		t.Fatal(s, e)
	}
	_, e = parseLoginResponse([]byte(`{"Ret":-40026,"message":"secret"}`), nil)
	var ae *AuthError
	if !errors.As(e, &ae) || ae.Code != -40026 {
		t.Fatal(e)
	}
}

func TestNGPasswordEncoding(t *testing.T) {
	// Fixed vectors independent of the implementation, including UTF-8 and +.
	f := passwordForm("admin", "密码+&=")
	if f.Get("U") != "YWRtaW4=" || f.Get("P") != "5a+G56CBKyY9" {
		t.Fatal("incorrect NG Base64")
	}
	v, e := url.ParseQuery(f.Encode())
	if e != nil || v.Get("P") != "5a+G56CBKyY9" || !strings.Contains(f.Encode(), "%2B") {
		t.Fatal("incorrect form escaping")
	}
}
func TestLoginOnlySubmitsOnce(t *testing.T) {
	posts := 0
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/vone/login/auth_param":
			b := string(fixture(t))
			b = strings.ReplaceAll(b, `auth_protocol:"1"`, `auth_protocol:"0"`)
			b = strings.ReplaceAll(b, `data_protocol:"1"`, `data_protocol:"0"`)
			w.Write([]byte(b))
		case "/":
			http.SetCookie(w, &http.Cookie{Name: "portal", Value: "ready", Path: "/"})
			w.Write([]byte("portal"))
		case "/vone/login/user_pswd":
			posts++
			if r.Method != "POST" {
				t.Error("wrong method")
			}
			r.ParseForm()
			identity, err := base64.StdEncoding.DecodeString(r.Form.Get("S_CODE"))
			if err != nil || len(identity) != 16 {
				t.Error("missing 16-byte client identity")
			}
			if r.Form.Get("U") != "YWRtaW4=" || r.Form.Get("P") != "cGFzcw==" {
				t.Error("wrong credential encoding")
			}
			if _, e := r.Cookie("portal"); e != nil {
				t.Error("cookie lost")
			}
			w.Write([]byte(`{"Ret":-40081,"message":"secret"}`))
		default:
			t.Error("unexpected request")
		}
	}))
	defer s.Close()
	c, e := New(easyconnect.Options{Server: s.URL, Dialer: &net.Dialer{}, Timeout: time.Second, Insecure: true})
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	for i := 0; i < 2; i++ {
		e = c.Login(context.Background(), "admin", "pass", nil)
		if e == nil || strings.Contains(e.Error(), "secret") {
			t.Fatal("unsafe result")
		}
	}
	if posts != 1 {
		t.Fatalf("submitted %d times", posts)
	}
}

func TestAuthRequestPreservesPortalAuthority(t *testing.T) {
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "portal.example:10443" || r.Header.Get("Origin") != "https://portal.example:10443" || r.Header.Get("Referer") != "https://portal.example:10443/vone/login/user_pswd/" {
			t.Error("HTTP authority changed to transport endpoint")
		}
		w.Write([]byte(`{"Ret":-40081}`))
	}))
	defer s.Close()
	c, err := New(easyconnect.Options{Server: "https://portal.example:10443", Dialer: &net.Dialer{}, Timeout: time.Second, Insecure: true})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.authHTTP = c.http
	endpoint, _ := url.Parse(s.URL)
	if _, _, err := c.authRequest(context.Background(), endpoint, "/vone/login/user_pswd", passwordForm("test", "test")); err != nil {
		t.Fatal(err)
	}
}

func TestDeviceIDCannotChangeDuringCaptchaContinuation(t *testing.T) {
	c := &Client{}
	if err := c.SetDeviceID("00112233445566778899aabbccddeeff"); err != nil {
		t.Fatal(err)
	}
	if c.deviceCode != "ABEiM0RVZneImaq7zN3u/w==" {
		t.Fatal("wrong device encoding")
	}
	if err := c.SetDeviceID("00112233445566778899aabbccddeeff"); err == nil {
		t.Fatal("identity allowed to reset")
	}
	if err := (&Client{}).SetDeviceID("invalid"); err == nil {
		t.Fatal("invalid identity accepted")
	}
}

func TestInitialPasswordChangeGuidance(t *testing.T) {
	message := (&AuthError{Code: -40024}).Error()
	for _, want := range []string{"首次登录", "-40024", "vpn.password", "交互式终端", "未自动重试"} {
		if !strings.Contains(message, want) {
			t.Fatalf("missing guidance %q", want)
		}
	}
}

func TestAuthErrorChineseMessages(t *testing.T) {
	for _, tc := range []struct {
		code int
		want string
	}{
		{-40025, "用户名或密码不正确，认证失败"},
		{-40018, "图形验证码错误"},
		{-40020, "账号已被临时锁定"},
		{-40026, "密码错误"},
		{-40199, "管理员要求修改密码"},
		{-49999, "认证被拒绝或需要额外认证"},
	} {
		err := &AuthError{Code: tc.code}
		message := err.Error()
		if !strings.Contains(message, tc.want) || !strings.Contains(message, fmt.Sprint(tc.code)) || !strings.Contains(message, "未自动重试") {
			t.Errorf("code %d: unexpected message %q", tc.code, message)
		}
	}
}
