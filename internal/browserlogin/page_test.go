package browserlogin

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

const sample = WeComURL + "?appid=app&agentid=10001&login_type=jssdk&state=st&redirect_uri=https%3A%2F%2Fgw.example%2Fpassport%2Fv1%2Fauth%2Fqywechat"

func TestSDKEntry(t *testing.T) {
	for _, entry := range []string{
		"http" + sample[5:], sample + "&state=other", sample + "#fragment",
		strings.Replace(sample, "open.work.weixin.qq.com", "other.example", 1),
		strings.Replace(sample, "/wwopen/", "/other/", 1),
		strings.Replace(sample, "https%3A", "http%3A", 1),
		strings.Replace(sample, "login_type=jssdk", "login_type=other", 1),
	} {
		if New("auth/qywechat", entry, "", 0).Automatic() {
			t.Error("unexpected automatic browser login")
		}
	}
}

func TestPage(t *testing.T) {
	p, err := New("auth/qywechat", sample, "", 0).Start(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	u, err := url.Parse(p.URL)
	if err != nil || u.Hostname() != "127.0.0.1" || u.Port() == "" || len(u.Path) < 24 || u.RawQuery != "" {
		t.Fatal("invalid loopback URL")
	}
	origin := "http://" + u.Host
	const answer = "https://gw.example/passport/v1/auth/qywechat?code=example&state=st"
	request := func(method, path, host, source, body string, status int) string {
		t.Helper()
		req, err := http.NewRequest(method, origin+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Host = host
		req.Header.Set("Origin", source)
		req.Header.Set("Content-Type", "text/plain")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal("loopback request failed")
		}
		defer resp.Body.Close()
		if resp.StatusCode != status {
			t.Fatalf("got %d, want %d", resp.StatusCode, status)
		}
		data, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		if status == 200 && (resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("Referrer-Policy") != "no-referrer" || !strings.Contains(resp.Header.Get("Content-Security-Policy"), "frame-ancestors 'none'")) {
			t.Fatal("missing browser protections")
		}
		return string(data)
	}
	request("GET", "/", u.Host, origin, "", 404)
	request("GET", u.Path, "other.example", origin, "", 404)
	request("HEAD", u.Path, u.Host, origin, "", 204)
	html := request("GET", u.Path, u.Host, origin, "", 200)
	for _, s := range []string{"gw.example", "ask_usePostMessage", "event.origin !== provider", "event.source !== frame.contentWindow", "frame.src =", WeComURL} {
		if !strings.Contains(html, s) {
			t.Error("missing browser content", s)
		}
	}
	request("POST", u.Path, u.Host, "https://other.example", answer, 403)
	request("POST", u.Path, u.Host, origin, strings.Repeat("x", 16385), 400)
	request("POST", u.Path, u.Host, origin, answer, 204)
	select {
	case value := <-p.Callback:
		if value.Callback != answer || value.Err != nil {
			t.Fatal("wrong callback")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("missing callback")
	}
	if _, ok := <-p.Callback; ok {
		t.Fatal("expected one callback")
	}
}

func TestPageCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	p, err := New("auth/qywechat", sample, "", 0).Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	cancel()
	select {
	case _, ok := <-p.Callback:
		if ok {
			t.Fatal("unexpected callback")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("page still running")
	}
}
