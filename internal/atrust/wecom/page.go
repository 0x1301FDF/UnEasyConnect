// Package wecom presents the WwLogin iframe in the user's own browser.
package wecom

import (
	"context"
	"crypto/rand"
	_ "embed"
	"errors"
	"html/template"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"uneasyconnect/internal/diagnostic"
)

const (
	EntryURL     = "https://open.work.weixin.qq.com/wwopen/sso/qrConnect"
	CallbackPath = "/passport/v1/auth/qywechat"
)

//go:embed page.html
var pageHTML string

var scan = template.Must(template.New("scan").Parse(pageHTML))

type Page struct {
	URL      string
	Callback <-chan string
	close    func()
}

func (p *Page) Close() { p.close() }

func IsEntry(u *url.URL) bool {
	return u.User == nil && u.Fragment == "" && u.Scheme+"://"+u.Host+u.EscapedPath() == EntryURL
}

// IsSDK limits automatic handling to the known WwLogin endpoint. Custom
// providers continue to use the manual browser challenge.
func IsSDK(entry string) bool {
	return sdkGateway(entry) != ""
}

func sdkGateway(entry string) string {
	u, err := url.Parse(entry)
	if err != nil || !IsEntry(u) {
		return ""
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil || q.Get("login_type") != "jssdk" {
		return ""
	}
	for _, k := range []string{"login_type", "appid", "agentid", "redirect_uri", "state"} {
		if len(q[k]) != 1 || strings.TrimSpace(q.Get(k)) == "" {
			return ""
		}
	}
	dest, err := url.Parse(q.Get("redirect_uri"))
	if err != nil || dest.Scheme != "https" || dest.Hostname() == "" || dest.User != nil || dest.Fragment != "" || dest.EscapedPath() != CallbackPath {
		return ""
	}
	return dest.Host
}

// Start serves one short-lived page on loopback. The gateway remains the
// redirect_uri; only the browser's WwLogin message travels through this page.
// The normal aTrust callback validator runs before any request to the gateway.
func Start(ctx context.Context, entry string) (*Page, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	gateway := sdkGateway(entry)
	if gateway == "" {
		return nil, errors.New("企业微信扫码入口无效")
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		diagnostic.Printf(ctx, "atrust.qywechat page=unavailable action=manual")
		return nil, errors.New("无法启动本机扫码页")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	deadline, _ := ctx.Deadline()
	host := ln.Addr().String()
	origin, path := "http://"+host, "/"+rand.Text()
	input, callback := make(chan string, 1), make(chan string, 1)
	done := make(chan struct{})
	var used atomic.Bool
	diagnostic.Printf(ctx, "atrust.qywechat page=ready")
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if ctx.Err() != nil || r.Host != host || r.URL.RequestURI() != path || used.Load() {
			http.NotFound(w, r)
			return
		}
		switch r.Method {
		case http.MethodHead:
			w.WriteHeader(http.StatusNoContent)
		case http.MethodGet:
			nonce := rand.Text()
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-src https://open.work.weixin.qq.com; connect-src 'self'; script-src 'nonce-"+nonce+"'; style-src 'nonce-"+nonce+"'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
			data := struct {
				Entry, Gateway, Nonce string
				Expires               int64
			}{entry, gateway, nonce, deadline.UnixMilli()}
			if scan.Execute(w, data) == nil && ctx.Err() == nil {
				diagnostic.Printf(ctx, "atrust.qywechat page=opened")
			}
		case http.MethodPost:
			if r.Header.Get("Origin") != origin || r.Header.Get("Content-Type") != "text/plain" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 16<<10))
			if err != nil || len(body) == 0 || !used.CompareAndSwap(false, true) {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusNoContent)
			_ = http.NewResponseController(w).Flush()
			input <- string(body)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	})
	srv := http.Server{Handler: handler, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: 10 * time.Second, MaxHeaderBytes: 16 << 10}
	go func() {
		if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
			cancel()
		}
	}()
	go func() {
		defer close(done)
		defer close(callback)
		defer cancel()
		defer srv.Close()
		select {
		case <-ctx.Done():
			diagnostic.Printf(ctx, "atrust.qywechat page=%s", diagnostic.Result(ctx.Err()))
		case value := <-input:
			diagnostic.Printf(ctx, "atrust.qywechat page=received")
			callback <- value
		}
	}()
	return &Page{URL: origin + path, Callback: callback, close: func() { cancel(); <-done }}, nil
}
