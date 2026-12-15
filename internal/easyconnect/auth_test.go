package easyconnect

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestAdditionalAuth(t *testing.T) {
	for _, kind := range []string{"sms", "totp"} {
		t.Run(kind, func(t *testing.T) {
			calls := 0
			s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Cookie") != "TWFID=initial" {
					t.Error("missing session")
				}
				switch r.URL.Path {
				case "/por/login_sms.csp":
					w.Write([]byte("<USER_PHONE>hidden</USER_PHONE>"))
				case "/por/login_sms1.csp", "/por/login_token.csp":
					calls++
					r.ParseForm()
					key := "svpn_inputsms"
					success := "Auth sms suc"
					if kind == "totp" {
						key = "svpn_inputtoken"
						success = "Totp auth succ"
					}
					if r.Form.Get(key) != "123456" {
						t.Error("incorrect code")
					}
					w.Write([]byte("<Auth><Message>" + success + "</Message><TwfID>authenticated</TwfID></Auth>"))
				default:
					t.Error("unexpected endpoint")
				}
			}))
			defer s.Close()
			c, e := New(Options{Server: s.URL, Dialer: &net.Dialer{}, Timeout: time.Second, Insecure: true, ChallengeHandler: func(_ context.Context, ch Challenge) (string, error) {
				if ch.Kind != kind {
					t.Error("wrong challenge")
				}
				return "123456", nil
			}})
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			c.session = "initial"
			next := "2"
			if kind == "totp" {
				next = "7"
			}
			if e = c.additionalAuth(context.Background(), map[string]string{"NextAuth": next}); e != nil {
				t.Fatal(e)
			}
			if calls != 1 || c.session != "authenticated" {
				t.Fatal("authentication not completed")
			}
		})
	}
}
func TestUnknownAuthentication(t *testing.T) {
	c := &Client{}
	e := c.additionalAuth(context.Background(), map[string]string{"NextAuth": "99"})
	if e == nil || !strings.Contains(e.Error(), "unsupported") {
		t.Fatal(e)
	}
}

func TestCertificateAuthentication(t *testing.T) {
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/por/login_cert.csp" || len(r.TLS.PeerCertificates) == 0 {
			t.Error("missing certificate exchange")
		}
		w.Write([]byte("<Auth><Result>1</Result><TwfID>authenticated</TwfID></Auth>"))
	}))
	s.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
	s.StartTLS()
	defer s.Close()
	cert := s.TLS.Certificates[0]
	c, e := New(Options{Server: s.URL, Dialer: &net.Dialer{}, Timeout: time.Second, Insecure: true, Certificate: &cert})
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	c.session = "initial"
	if e = c.additionalAuth(context.Background(), map[string]string{"NextAuth": "0"}); e != nil {
		t.Fatal(e)
	}
	if c.session != "authenticated" {
		t.Fatal("session not updated")
	}
}

func TestCaptchaLogin(t *testing.T) {
	key, e := rsa.GenerateKey(rand.Reader, 1024)
	if e != nil {
		t.Fatal(e)
	}
	seen := false
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/por/login_auth.csp":
			fmt.Fprintf(w, "<Auth><TwfID>initial</TwfID><RSA_ENCRYPT_KEY>%x</RSA_ENCRYPT_KEY><RndImg>1</RndImg></Auth>", key.N)
		case "/por/rand_code.csp":
			if r.Header.Get("Cookie") != "TWFID=initial" {
				t.Error("missing captcha session")
			}
			w.Write([]byte("test-image"))
		case "/por/login_psw.csp":
			r.ParseForm()
			if r.Form.Get("svpn_rand_code") != "ABCD" {
				t.Error("missing captcha answer")
			}
			seen = true
			w.Write([]byte("<Auth><Result>1</Result><NextAuth>-1</NextAuth><TwfID>authenticated</TwfID></Auth>"))
		default:
			t.Error("unexpected path")
		}
	}))
	defer s.Close()
	c, e := New(Options{Server: s.URL, Dialer: &net.Dialer{}, Timeout: time.Second, Insecure: true, ChallengeHandler: func(_ context.Context, ch Challenge) (string, error) {
		if ch.Kind != "captcha" || string(ch.Image) != "test-image" {
			t.Error("wrong challenge")
		}
		return "ABCD", nil
	}})
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	if e = c.Login(context.Background(), "user", "password"); e != nil {
		t.Fatal(e)
	}
	if !seen {
		t.Fatal("password not submitted")
	}
}

func TestNonInteractiveDoesNotSendSMS(t *testing.T) {
	c, err := New(Options{Server: "https://127.0.0.1:1", Dialer: &net.Dialer{}, Timeout: time.Second, NonInteractive: true})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	err = c.additionalAuth(context.Background(), map[string]string{"NextAuth": "2"})
	if err == nil || !strings.Contains(err.Error(), "interactive terminal") {
		t.Fatalf("should stop before contacting SMS endpoint: %v", err)
	}
}
