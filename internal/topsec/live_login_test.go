package topsec

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"testing"
	"time"
	"uneasyconnect/internal/easyconnect"
)

func TestAuthorizedPasswordLogin(t *testing.T) {
	path := os.Getenv("TOPSEC_LOGIN_CONFIG")
	if path == "" || os.Getenv("TOPSEC_LOGIN_ONCE") != "1" {
		t.Skip("explicit authorized login configuration required")
	}
	b, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	var v struct {
		Server, Username, Password, CA string
		Insecure                       bool
	}
	if json.Unmarshal(b, &v) != nil {
		t.Fatal("invalid private configuration")
	}
	c, e := New(easyconnect.Options{Server: v.Server, Dialer: &net.Dialer{}, Timeout: 15 * time.Second, Insecure: v.Insecure})
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	var ca []byte
	if v.CA != "" {
		ca, e = os.ReadFile(v.CA)
		if e != nil {
			t.Fatal(e)
		}
	}
	if e = c.Login(context.Background(), v.Username, v.Password, ca); e != nil {
		t.Fatal(e)
	}
	t.Log("password authentication succeeded; private session received; no tunnel created")
	if out := os.Getenv("TOPSEC_LOGIN_CAPTURE"); out != "" {
		if e := os.WriteFile(out, c.loginInfo, 0600); e != nil {
			t.Fatal(e)
		}
	}
	if os.Getenv("TOPSEC_FETCH_RESOURCES") == "1" {
		b, e := c.FetchPortalResources(context.Background())
		if e != nil {
			t.Fatal(e)
		}
		items, e := ParsePortalResources(b)
		if e != nil {
			t.Fatal(e)
		}
		t.Logf("portal resources parsed: count=%d; values withheld", len(items))
	}

}

// This opt-in probe never reads or submits the account credentials.
func TestAuthorizedCaptchaFetch(t *testing.T) {
	path := os.Getenv("TOPSEC_CAPTCHA_CONFIG")
	if path == "" {
		t.Skip("explicit captcha probe configuration required")
	}
	b, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	var v struct {
		Server, CA string
		Insecure   bool
	}
	if json.Unmarshal(b, &v) != nil {
		t.Fatal("invalid private configuration")
	}
	c, e := New(easyconnect.Options{Server: v.Server, Dialer: &net.Dialer{}, Timeout: 15 * time.Second, Insecure: v.Insecure})
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	var ca []byte
	if v.CA != "" {
		ca, e = os.ReadFile(v.CA)
		if e != nil {
			t.Fatal(e)
		}
	}
	challenge, e := c.FetchCaptcha(context.Background(), ca)
	if e != nil {
		t.Fatal(e)
	}
	t.Logf("captcha fetched: format=%s bytes=%d; binding cookie present; no credentials submitted", challenge.Format, len(challenge.Image))
}
