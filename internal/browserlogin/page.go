package browserlogin

import (
	"context"
	"crypto/rand"
	_ "embed"
	"errors"
	"html/template"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"time"

	"uneasyconnect/internal/diagnostic"
)

//go:embed page.html
var pageHTML string

var scan = template.Must(template.New("scan").Parse(pageHTML))

type Result struct {
	Callback string
	Err      error
}

type Page struct {
	URL      string
	Callback <-chan Result
	close    func()
}

func (p *Page) Close() { p.close() }

// Start serves one short-lived page on loopback. The gateway remains
// the redirect_uri and the final callback is validated by the session.
func (s *Scan) Start(ctx context.Context) (*Page, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !s.Automatic() {
		return nil, errors.New("扫码入口无效")
	}
	trace := func(result string) { diagnostic.Printf(ctx, "atrust.%s page=%s", s.provider, result) }
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		trace("unavailable action=manual")
		return nil, errors.New("无法启动本机扫码页")
	}
	timeout := 5 * time.Minute
	if s.timeout > 0 {
		timeout = min(timeout, s.timeout)
	}
	// Once a code has arrived, the provider exchange has its own deadline.
	ctx, cancel := context.WithCancel(ctx)
	deadline := time.Now().Add(timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	host := ln.Addr().String()
	origin, path := "http://"+host, "/"+rand.Text()
	type message struct{ kind, value string }
	input, callback := make(chan message, 1), make(chan Result, 1)
	done := make(chan struct{})
	var used atomic.Bool
	trace("ready")
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if ctx.Err() != nil || !time.Now().Before(deadline) || r.Host != host || r.URL.RequestURI() != path || used.Load() {
			http.NotFound(w, r)
			return
		}
		switch r.Method {
		case http.MethodHead:
			w.WriteHeader(http.StatusNoContent)
		case http.MethodGet:
			nonce := rand.Text()
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-src "+s.origin+"; connect-src 'self'; script-src 'nonce-"+nonce+"'; style-src 'nonce-"+nonce+"'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
			data := struct {
				Entry, Gateway, Nonce, Provider, Name, Mode, Manual string
				Expires                                             int64
			}{s.frame, s.gateway, nonce, s.origin, s.Name, s.Mode, s.entry.String(), deadline.UnixMilli()}
			if scan.Execute(w, data) == nil && ctx.Err() == nil {
				trace("opened")
			}
		case http.MethodPost:
			if r.Header.Get("Origin") != origin || r.Header.Get("Content-Type") != "text/plain" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 16<<10))
			kind := r.Header.Get("X-Scan-Result")
			if err != nil || len(body) == 0 || (kind != "" && kind != "manual" && kind != "denied") || !time.Now().Before(deadline) || !used.CompareAndSwap(false, true) {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusNoContent)
			_ = http.NewResponseController(w).Flush()
			input <- message{kind, string(body)}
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
		timer := time.NewTimer(time.Until(deadline))
		defer timer.Stop()
		select {
		case <-timer.C:
			trace("timeout")
		case <-ctx.Done():
			trace(diagnostic.Result(ctx.Err()))
		case msg := <-input:
			trace("received")
			var result Result
			switch msg.kind {
			case "denied":
				result.Err = errors.New(s.Name + "未授权本次登录，请重新登录")
			case "manual":
				result.Callback = msg.value
			default:
				result.Callback, result.Err = s.complete(ctx, msg.value, nil)
			}
			if ctx.Err() == nil {
				callback <- result
			}
		}
	}()
	return &Page{URL: origin + path, Callback: callback, close: func() { cancel(); <-done }}, nil
}
