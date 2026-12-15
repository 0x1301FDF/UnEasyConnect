package topsec

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"uneasyconnect/internal/easyconnect"
)

func fixture(t *testing.T) []byte {
	t.Helper()
	b, e := os.ReadFile("testdata/auth_param.txt")
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func TestGatewayAuthConfig(t *testing.T) {
	c, e := ParseAuthConfig(fixture(t))
	if e != nil {
		t.Fatal(e)
	}
	u, _ := url.Parse("https://vpn.example:10443")
	a, d, e := c.Endpoints(u)
	if e != nil || a != "vpn.example:8443" || d != a || c.MTU != 1300 || c.Password != "on" || c.ClientCheck != "off" {
		t.Fatalf("%+v %s %s %v", c, a, d, e)
	}
	c.AuthProtocol = "0"
	c.DataProtocol = "0"
	a, _, e = c.Endpoints(u)
	if e != nil || a != "vpn.example:10443" {
		t.Fatal(a, e)
	}
	c.AuthProtocol = "1"
	c.DataProtocol = "1"
	c.DataPort = ""
	if _, _, e = c.Endpoints(u); e == nil {
		t.Fatal("accepted missing GM port")
	}
}
func TestRejectUnsafeAuthConfig(t *testing.T) {
	b := string(fixture(t))
	for _, s := range []string{
		b + ";alert(1)", strings.Replace(b, `pswd:"on"`, `pswd:process.exit()`, 1), strings.Replace(b, `auth_protocol:"1"`, `auth_protocol:"9"`, 1),
		strings.Replace(b, `auth_port:"8443"`, `auth_port:"65536"`, 1), strings.Replace(b, `pswd:"on"`, `pswd:"on",pswd:"off"`, 1), strings.Replace(b, `pswd:"on"`, `pswd:null`, 1), `{"vpn_version":"unterminated}`, strings.Repeat(" ", 1<<20+1),
	} {
		if _, e := ParseAuthConfig([]byte(s)); e == nil {
			t.Fatal("accepted invalid configuration")
		}
	}
}
func TestProbeTransport(t *testing.T) {
	b := fixture(t)
	requests := 0
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if r.Method != "GET" || r.URL.Path != "/vone/login/auth_param" || r.Header.Get("Authorization") != "" {
			t.Error("unexpected request")
		}
		w.Write(b)
	}))
	defer s.Close()
	newClient := func(insecure bool) *Client {
		c, e := New(easyconnect.Options{Server: s.URL, Dialer: &net.Dialer{}, Timeout: time.Second, Insecure: insecure})
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(c.Close)
		return c
	}
	if _, e := newClient(false).Probe(context.Background()); e == nil {
		t.Fatal("trusted unknown certificate")
	}
	r, e := newClient(true).Probe(context.Background())
	if e != nil || !r.LoginSupported || r.AuthProtocol != "1" || r.TLSVersion == "" || requests != 1 {
		t.Fatalf("%+v %v requests=%d", r, e, requests)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e = newClient(true).Probe(ctx); e == nil {
		t.Fatal("ignored cancellation")
	}
}
func TestProbeRejectsRedirectAndOversize(t *testing.T) {
	for _, kind := range []string{"redirect", "oversize", "status"} {
		t.Run(kind, func(t *testing.T) {
			s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch kind {
				case "redirect":
					http.Redirect(w, r, "https://example.invalid", 302)
				case "oversize":
					io.WriteString(w, strings.Repeat(" ", 1<<20+1))
				default:
					w.WriteHeader(403)
				}
			}))
			defer s.Close()
			c, e := New(easyconnect.Options{Server: s.URL, Dialer: &net.Dialer{}, Timeout: time.Second, Insecure: true})
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			if _, e = c.Probe(context.Background()); e == nil {
				t.Fatal("accepted response")
			}
		})
	}
}
func TestLegacyPortalTLS(t *testing.T) {
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(fixture(t)) }))
	s.TLS = &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_CBC_SHA256}}
	s.StartTLS()
	defer s.Close()
	c, e := New(easyconnect.Options{Server: s.URL, Dialer: &net.Dialer{}, Timeout: time.Second, Insecure: true})
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	r, e := c.Probe(context.Background())
	if e != nil || r.CipherSuite != "TLS_RSA_WITH_AES_128_CBC_SHA256" {
		t.Fatal(r, e)
	}
}
func TestFrameWireAndStream(t *testing.T) {
	// Independently specified big-endian header with compression flag and body.
	wire := []byte{0, 0, 0, 7, 0, 0, 0, 31, 0, 0, 0, 3, 0, 0, 0, 1, 0x45, 0, 1}
	f, e := ReadFrame(bytes.NewReader(wire))
	if e != nil || f.Return != 7 || f.Type != 31 || f.Version != 1 || !f.Compressed() {
		t.Fatal(f, e)
	}
	b, e := f.MarshalBinary()
	if e != nil || !bytes.Equal(b, wire) {
		t.Fatal(b, e)
	}
	stream := bytes.NewReader(append(append([]byte{}, wire...), wire...))
	for i := 0; i < 2; i++ {
		if _, e = ReadFrame(io.LimitReader(stream, int64(len(wire)))); e != nil {
			t.Fatal(e)
		}
	}
	if _, e = ReadFrame(stream); e != io.EOF {
		t.Fatal(e)
	}
	for i := 1; i < len(wire); i++ {
		if _, e = ReadFrame(bytes.NewReader(wire[:i])); e == nil {
			t.Fatal("accepted truncated frame")
		}
	}
	oversized := make([]byte, 16)
	binary.BigEndian.PutUint32(oversized[8:], MaxPayload+1)
	if _, e = ReadFrame(bytes.NewReader(oversized)); e == nil {
		t.Fatal("accepted oversized frame")
	}
	if _, e = (Frame{Payload: make([]byte, MaxPayload+1)}).MarshalBinary(); e == nil {
		t.Fatal("encoded oversized frame")
	}
}
