package topsec

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"testing"
	"time"
	"uneasyconnect/internal/easyconnect"
	"uneasyconnect/internal/vpn"
)

func TestAuthorizedDataAccess(t *testing.T) {
	path, target := os.Getenv("TOPSEC_DATA_CONFIG"), os.Getenv("TOPSEC_DATA_TARGET")
	if path == "" || target == "" || os.Getenv("TOPSEC_DATA_LOGIN_ONCE") != "1" {
		t.Skip("explicit live data test authorization required")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Server, Username, Password string
		Insecure                   bool
	}
	if json.Unmarshal(b, &cfg) != nil {
		t.Fatal("invalid private configuration")
	}
	c, err := New(easyconnect.Options{Server: cfg.Server, Dialer: &net.Dialer{}, Timeout: 10 * time.Second, Insecure: cfg.Insecure})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	if err = c.Login(ctx, cfg.Username, cfg.Password, nil); err != nil {
		t.Fatal(err)
	}
	tun, err := c.OpenTunnel(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tun.Close()
	config, err := parseNetworkConfig(c.loginInfo)
	if err != nil {
		t.Fatal(err)
	}
	network, err := vpn.New(tun, config.DNS)
	if err != nil {
		t.Fatal(err)
	}
	defer network.Close()
	tr := &http.Transport{DialContext: network.DialContext, TLSClientConfig: &tls.Config{InsecureSkipVerify: cfg.Insecure}}
	defer tr.CloseIdleConnections()
	hc := &http.Client{Transport: tr, Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, "GET", target, nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	n, err := io.Copy(io.Discard, io.LimitReader(res.Body, 1<<20))
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("Go tunnel HTTPS status=%d body_bytes=%d", res.StatusCode, n)
	if res.StatusCode < 200 || res.StatusCode >= 400 {
		t.Fatal("target did not return a successful response or redirect")
	}
}
