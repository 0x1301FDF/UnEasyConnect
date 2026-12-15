package topsec

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http/httptest"
	"testing"
	"time"

	"uneasyconnect/internal/easyconnect"
)

// Exercise both the data TLS handshake and NG framing using a local certificate.
func TestTLSDataTunnel(t *testing.T) {
	portal := httptest.NewTLSServer(nil)
	defer portal.Close()
	roots := x509.NewCertPool()
	roots.AddCert(portal.Certificate())
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: portal.TLS.Certificates,
		MinVersion:   tls.VersionTLS12, MaxVersion: tls.VersionTLS12,
		CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_CBC_SHA256},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	done := make(chan error, 1)
	go func() { done <- acceptNGTestTunnel(ln) }()
	c, err := New(easyconnect.Options{Server: portal.URL, Dialer: &net.Dialer{}, Timeout: 3 * time.Second, RootCAs: roots})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.session = "test"
	c.dataProtocol = "0"
	c.dataEndpoint = ln.Addr().String()
	c.loginInfo = []byte(`{"user_param":{"vpn_version":"ngvone","sm_priority":"SM4","compress":"off"},"net_param":{"vip_v4":"192.0.2.7","vip_mask":"255.255.255.0"}}`)
	tunnel, err := c.OpenTunnel(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if tunnel.IP.String() != "192.0.2.7" {
		t.Fatal(tunnel.IP)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func acceptNGTestTunnel(ln net.Listener) error {
	conn, err := ln.Accept()
	if err != nil {
		return err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	preamble := make([]byte, len(naConnect))
	if _, err = io.ReadFull(conn, preamble); err != nil {
		return err
	}
	if string(preamble) != naConnect {
		return errors.New("missing NG preamble")
	}
	login, err := ReadFrame(conn)
	if err != nil {
		return err
	}
	if login.Type != 1 || login.Version != 1 || len(login.Payload) != 0x148 {
		return errors.New("unexpected NG login")
	}
	ack, err := (Frame{Type: 2, Version: 1}).MarshalBinary()
	if err != nil {
		return err
	}
	if err = writeAll(conn, ack); err != nil {
		return err
	}
	ready, err := ReadFrame(conn)
	if err != nil {
		return err
	}
	if ready.Type != 7 || len(ready.Payload) != 8 {
		return errors.New("missing network ready frame")
	}
	return nil
}

func TestDataProtocolSelection(t *testing.T) {
	portal := httptest.NewTLSServer(nil)
	defer portal.Close()
	roots := x509.NewCertPool()
	roots.AddCert(portal.Certificate())
	c, err := New(easyconnect.Options{Server: "https://wrong.invalid", Dialer: &net.Dialer{}, Timeout: time.Second, RootCAs: roots})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.dataEndpoint = portal.Listener.Addr().String()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	c.dataProtocol = "0"
	var mismatch x509.HostnameError
	if _, err = c.dialData(ctx); !errors.As(err, &mismatch) {
		t.Fatalf("expected hostname rejection: %v", err)
	}
	d := &pipeDialer{}
	c.opts.Dialer = d
	c.dataProtocol = "1"
	c.caPEM = []byte("invalid CA")
	if _, err = c.dialData(ctx); err == nil || d.peer != nil {
		t.Fatal("TLCP configuration failure must not fall back to TLS")
	}
	c.dataProtocol = "unknown"
	if _, err = c.dialData(ctx); err == nil || d.peer != nil {
		t.Fatal("unknown protocol must not dial")
	}
}
