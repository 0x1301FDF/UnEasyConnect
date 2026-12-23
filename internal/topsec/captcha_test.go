package topsec

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image"
	"image/png"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"uneasyconnect/internal/easyconnect"
)

func TestCaptchaContinuation(t *testing.T) {
	for _, policy := range []string{"on", "auto", "explicit", "off"} {
		t.Run(policy, func(t *testing.T) {
			posts, images := 0, 0
			code := -40026
			if policy == "on" {
				code = -40016
			}
			if policy == "explicit" {
				policy = "auto"
				code = -40016
			}
			var img bytes.Buffer
			png.Encode(&img, image.NewRGBA(image.Rect(0, 0, 100, 30)))
			s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/vone/login/auth_param":
					b := strings.ReplaceAll(string(fixture(t)), `protocol:"1"`, `protocol:"0"`)
					b = strings.ReplaceAll(b, `gid:"auto"`, `gid:"`+policy+`"`)
					w.Write([]byte(b))
				case "/":
					w.Write([]byte("portal"))
				case "/vone/login/gid":
					images++
					http.SetCookie(w, &http.Cookie{Name: "cgid", Value: strings.Repeat("x", images), Path: "/vone/login/", Secure: true})
					w.Write(img.Bytes())
				case "/vone/login/user_pswd":
					posts++
					r.ParseForm()
					if r.Form.Get("Gid") == "" {
						fmt.Fprintf(w, `{"Ret":%d}`, code)
						return
					}
					if r.Form.Get("Gid") != "a+&B" || r.Form.Get("AUTH_CODE") != "" {
						t.Error("wrong captcha form")
					}
					ck, err := r.Cookie("cgid")
					if err != nil || ck.Value != "xx" {
						t.Error("latest captcha binding lost")
					}
					w.Write([]byte(`{"Ret":0,"topafasfasfassession_id":"test"}`))
				default:
					t.Error("unexpected path")
				}
			}))
			defer s.Close()
			c, err := New(easyconnect.Options{Server: s.URL, Dialer: &net.Dialer{}, Timeout: time.Second, Insecure: true})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			ctx := context.Background()
			err = c.Login(ctx, "admin", "pass", nil)
			var ae *AuthError
			if !errors.As(err, &ae) || ae.Code != code {
				t.Fatal(err)
			}
			want := 0
			if policy == "off" {
				if !errors.As(err, &ae) || ae.Code != -40026 || c.CaptchaPending() || posts != 1 || images != 0 {
					t.Fatal("unexpected captcha continuation")
				}
				return
			}
			if !c.CaptchaPending() {
				t.Fatal("missing captcha continuation")
			}
			if policy == "auto" {
				want = 1
			}
			if posts != want {
				t.Fatal("unexpected initial submission count", posts)
			}
			if err = c.Login(ctx, "admin", "pass", nil); !errors.As(err, &ae) || posts != want {
				t.Fatal("retried without captcha")
			}
			for i := 0; i < 2; i++ {
				cap, err := c.FetchCaptcha(ctx, nil)
				if err != nil || cap.Format != "png" {
					t.Fatal(err)
				}
			}
			if err = c.LoginWithCaptcha(ctx, "admin", "pass", "a+&B", nil); err != nil {
				t.Fatal(err)
			}
			if posts != want+1 {
				t.Fatal(posts)
			}
			if err = c.LoginWithCaptcha(ctx, "admin", "pass", "a+&B", nil); err == nil || posts != want+1 {
				t.Fatal("replayed answer")
			}
		})
	}
}

func TestCaptchaRejectsInvalidImageAndMissingBinding(t *testing.T) {
	for _, validImage := range []bool{false, true} {
		s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if validImage {
				png.Encode(w, image.NewRGBA(image.Rect(0, 0, 2, 2)))
			} else {
				w.Write([]byte("<html>error</html>"))
			}
		}))
		c, err := New(easyconnect.Options{Server: s.URL, Dialer: &net.Dialer{}, Timeout: time.Second, Insecure: true})
		if err != nil {
			t.Fatal(err)
		}
		c.authHTTP = c.http
		c.authEndpoint = c.entry
		if _, err = c.FetchCaptcha(context.Background(), nil); err == nil || c.captchaFetched {
			t.Fatal("accepted invalid challenge")
		}
		c.Close()
		s.Close()
	}
}
