package browserlogin

import (
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestDingTalkOptionalCorpID(t *testing.T) {
	const redirect = "https://gw.example/passport/v1/auth/dingtalk"
	entry := DingTalkURL + "?client_id=app&scope=openid&response_type=code&state=s&redirect_uri=" + url.QueryEscape(redirect)
	for _, suffix := range []string{"", "&corpId=corp"} {
		s := New("auth/dingtalk", entry+suffix, "office", 0)
		frame, err := url.Parse(s.frame)
		if err != nil || !s.Automatic() || s.Mode != "ding_new" || frame.Query().Get("iframe") != "true" ||
			frame.Query().Has("corpId") != (suffix != "") || frame.Query().Get("scope") != "openid" {
			t.Error("unexpected DingTalk frame", suffix)
			continue
		}
		want := redirect + "?authCode=test&state=s"
		if got, err := s.complete(t.Context(), want, nil); err != nil || got != want {
			t.Error("lost DingTalk login result")
		}
	}
	for _, invalid := range []string{
		entry + "&corpId=a&corpId=b", entry + "&state=other", entry + "&redirect_uri=other",
		strings.Replace(entry, "scope=openid", "scope=", 1),
		strings.Replace(entry, "login.dingtalk.com", "other.example", 1),
	} {
		if New("auth/dingtalk", invalid, "", 0).Automatic() {
			t.Error("unexpected automatic DingTalk login")
		}
	}
}

func TestTemporaryCodeExchange(t *testing.T) {
	for _, tc := range []struct{ kind, entry, frame, key string }{
		{"dingtalk", "https://oapi.dingtalk.com/connect/oauth2/sns_authorize?appid=id", "https://login.dingtalk.com/login/qrcode.htm", "loginTmpCode"},
		{"feishu", "https://passport.feishu.cn/suite/passport/oauth/authorize?client_id=id", "https://passport.feishu.cn/suite/passport/sso/qr", "tmp_code"},
		{"feishu", "https://accounts.feishu.cn/open-apis/authen/v1/authorize?client_id=id", "https://accounts.feishu.cn/accounts/auth_login/qr", "tmp_code"},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			redirect := "https://gw.example:8888/passport/v1/auth/" + tc.kind
			entry := tc.entry + "&state=s&redirect_uri=" + url.QueryEscape(redirect)
			s := New("auth/"+tc.kind, entry, "office", 0)
			frame, err := url.Parse(s.frame)
			if err != nil || !strings.HasPrefix(s.frame, tc.frame+"?") || frame.Query().Get("goto") != entry || s.origin != "https://"+frame.Host {
				t.Fatal("wrong embedded login")
			}
			for _, bad := range []string{entry + "&" + tc.key + "=evil", strings.Replace(entry, ".com/", ".com.invalid/", 1), strings.Replace(entry, ".cn/", ".cn.invalid/", 1), strings.Replace(entry, "?", "/other?", 1), entry + "&redirect_uri=other"} {
				if bad != entry && New("auth/"+tc.kind, bad, "", 0).Automatic() {
					t.Fatal("untrusted site accepted")
				}
			}
			for _, status := range []int{200, 302, 303, 403} {
				count := 0
				want := redirect + "?code=final&state=s"
				transport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
					count++
					if count != 1 || r.URL.Query().Get(tc.key) != "tmp&+%" || r.URL.Query().Get("redirect_uri") != redirect || r.URL.Query().Get("state") != "s" || r.URL.Query().Has("code") || r.Header.Get("Cookie") != "" || r.Header.Get("x-csrf-token") != "" || !strings.HasPrefix(r.URL.String(), strings.Split(tc.entry, "?")[0]+"?") {
						t.Fatal("untrusted request or redirect followed")
					}
					return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader("")), Header: http.Header{"Location": {want}}}, nil
				})
				got, err := s.complete(t.Context(), "tmp&+%", transport)
				if count != 1 || (err == nil) != (status == 302 || status == 303) || err == nil && got != want || err != nil && (got != "" || strings.Contains(err.Error(), "tmp")) {
					t.Fatal("unexpected code exchange", status, err)
				}
			}
		})
	}
}

func TestGovDingTalkMessage(t *testing.T) {
	redirect := "https://gw.example:8443/passport/v1/auth/govDingtalk"
	entry := "https://login-pro.ding.zj.gov.cn/oauth2/auth.htm?client_id=id&embedMode=1&state=a%2Bb&redirect_uri=" + url.QueryEscape(redirect)
	for _, domain := range []string{"", "office & x"} {
		s := New("auth/govDingtalk", entry, domain, 0)
		if !s.Automatic() || strings.Contains(s.frame, "state=") {
			t.Fatal("state exposed to iframe")
		}
		callback, err := s.complete(t.Context(), "secret?&+", nil)
		u, parseErr := url.Parse(callback)
		if err != nil || parseErr != nil || !strings.HasPrefix(callback, redirect+"?") || u.Query().Get("code") != "secret?&+" || u.Query().Get("state") != "a+b" || u.Query().Get("sfDomain") != domain || u.Query().Has("sfDomain") != (domain != "") {
			t.Fatal("wrong callback")
		}
	}
}

func TestScanExpiry(t *testing.T) {
	s := New("auth/qywechat", sample, "", 15*time.Millisecond)
	p, err := s.Start(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	select {
	case _, ok := <-p.Callback:
		if ok {
			t.Fatal("unexpected result")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("gateway lifetime ignored")
	}
}
