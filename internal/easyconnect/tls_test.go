package easyconnect

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type tlsTestPKI struct {
	root, intermediate *x509.Certificate
	issuerKey, leafKey *rsa.PrivateKey
}

func newTLSTestPKI(t *testing.T) *tlsTestPKI {
	t.Helper()
	key := func() *rsa.PrivateKey {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	rootKey := key()
	p := &tlsTestPKI{issuerKey: key(), leafKey: key()}
	now := time.Now()
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test root"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	p.root = issueTLSCert(t, root, root, &rootKey.PublicKey, rootKey)
	issuer := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "test intermediate"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	p.intermediate = issueTLSCert(t, issuer, p.root, &p.issuerKey.PublicKey, rootKey)
	return p
}

func issueTLSCert(t *testing.T, template, parent *x509.Certificate, publicKey any, key *rsa.PrivateKey) *x509.Certificate {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, template, parent, publicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func (p *tlsTestPKI) leaf(t *testing.T, hostname string, expired, clientOnly bool) tls.Certificate {
	t.Helper()
	now := time.Now()
	cert := &x509.Certificate{SerialNumber: big.NewInt(3), DNSNames: []string{hostname}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	if expired {
		cert.NotAfter = now.Add(-time.Minute)
	}
	if clientOnly {
		cert.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	leaf := issueTLSCert(t, cert, p.intermediate, &p.leafKey.PublicKey, p.issuerKey)
	return tls.Certificate{Certificate: [][]byte{leaf.Raw}, PrivateKey: p.leafKey, Leaf: leaf}
}

type tlsTestDialer struct{ address string }

func (d tlsTestDialer) DialContext(ctx context.Context, network, _ string) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, network, d.address)
}

// Serve a complete HTTPS chain and a separately selected L3IP chain on the
// same TCP endpoint, reproducing the gateway's two ClientHello paths.
func newTLSChainGateway(t *testing.T, p *tlsTestPKI, tunnel tls.Certificate, insecure bool) *Client {
	t.Helper()
	https := p.leaf(t, "vpn.example", false, false)
	https.Certificate = append(https.Certificate, p.intermediate.Raw)
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "<Auth><TwfID>preauth</TwfID><RSA_ENCRYPT_KEY>%x</RSA_ENCRYPT_KEY><VPNVERSION>test</VPNVERSION><RndImg>0</RndImg></Auth>", p.leafKey.N)
	}))
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.TLS = &tls.Config{Certificates: []tls.Certificate{https}, GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		if len(hello.SupportedVersions) > 0 && hello.SupportedVersions[0] == tls.VersionTLS11 {
			return &tls.Config{Certificates: []tls.Certificate{tunnel}, MinVersion: tls.VersionTLS11, MaxVersion: tls.VersionTLS11, CipherSuites: []uint16{tls.TLS_RSA_WITH_RC4_128_SHA}}, nil
		}
		return nil, nil
	}}
	s.StartTLS()
	t.Cleanup(s.Close)
	roots := x509.NewCertPool()
	roots.AddCert(p.root)
	c, err := New(Options{Server: "https://vpn.example", Dialer: tlsTestDialer{s.Listener.Addr().String()}, Timeout: 3 * time.Second, RootCAs: roots, Insecure: insecure})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c
}

func checkTunnelHandshake(t *testing.T, c *Client, wantError string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := c.tunnelTLS(ctx)
	if conn != nil {
		conn.Close()
	}
	if wantError == "" {
		if err != nil {
			t.Fatal(err)
		}
	} else if err == nil || !strings.Contains(err.Error(), wantError) {
		t.Fatalf("want %q, got %v", wantError, err)
	}
}

func TestTunnelTLSCompletesVerifiedHTTPSChain(t *testing.T) {
	p := newTLSTestPKI(t)
	c := newTLSChainGateway(t, p, p.leaf(t, "vpn.example", false, false), false)
	checkTunnelHandshake(t, c, "unknown authority")
	if _, err := c.Probe(context.Background()); err != nil {
		t.Fatal(err)
	}
	checkTunnelHandshake(t, c, "")
	// No state or trust can leak to another client, even for the same hostname.
	other := newTLSChainGateway(t, p, p.leaf(t, "vpn.example", false, false), false)
	checkTunnelHandshake(t, other, "unknown authority")
	// Cached intermediates must not bypass the configured root trust store.
	c.tls.RootCAs = x509.NewCertPool()
	checkTunnelHandshake(t, c, "unknown authority")
}

func TestTunnelTLSChainCompletionRejectsInvalidCertificates(t *testing.T) {
	p := newTLSTestPKI(t)
	untrusted := newTLSTestPKI(t)
	untrustedChain := untrusted.leaf(t, "vpn.example", false, false)
	untrustedChain.Certificate = append(untrustedChain.Certificate, untrusted.intermediate.Raw, untrusted.root.Raw)
	for _, tc := range []struct {
		name string
		cert tls.Certificate
		want string
	}{
		{"hostname", p.leaf(t, "other.example", false, false), "not vpn.example"},
		{"expired", p.leaf(t, "vpn.example", true, false), "expired"},
		{"client-only", p.leaf(t, "vpn.example", false, true), "incompatible key usage"},
		{"untrusted", untrustedChain, "unknown authority"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newTLSChainGateway(t, p, tc.cert, false)
			if _, err := c.Probe(context.Background()); err != nil {
				t.Fatal(err)
			}
			checkTunnelHandshake(t, c, tc.want)
		})
	}
}

func TestTunnelTLSCompleteChainWithoutHTTPS(t *testing.T) {
	p := newTLSTestPKI(t)
	cert := p.leaf(t, "vpn.example", false, false)
	cert.Certificate = append(cert.Certificate, p.intermediate.Raw)
	c := newTLSChainGateway(t, p, cert, false)
	checkTunnelHandshake(t, c, "")
}

func TestTunnelTLSDoesNotLearnFromUnverifiedHTTPS(t *testing.T) {
	p := newTLSTestPKI(t)
	c := newTLSChainGateway(t, p, p.leaf(t, "vpn.example", false, false), true)
	if _, err := c.Probe(context.Background()); err != nil {
		t.Fatal(err)
	}
	checkTunnelHandshake(t, c, "") // Explicit verify:false remains supported.
	c.tls.InsecureSkipVerify = false
	checkTunnelHandshake(t, c, "unknown authority")
	// With verification enabled, an untrusted HTTPS endpoint must still fail.
	other := newTLSChainGateway(t, p, p.leaf(t, "vpn.example", false, false), false)
	other.tls.RootCAs = x509.NewCertPool()
	if _, err := other.Probe(context.Background()); err == nil {
		t.Fatal("accepted untrusted HTTPS")
	}
	checkTunnelHandshake(t, other, "unknown authority")
}

func TestTunnelTLSIntermediateCacheConcurrentRefresh(t *testing.T) {
	p := newTLSTestPKI(t)
	c := newTLSChainGateway(t, p, p.leaf(t, "vpn.example", false, false), false)
	if _, err := c.Probe(context.Background()); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			if _, err := c.Probe(context.Background()); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	defer wg.Wait()
	for i := 0; i < 20; i++ {
		checkTunnelHandshake(t, c, "")
	}
}

func TestTunnelTLSFingerprints(t *testing.T) {
	p := newTLSTestPKI(t)
	leaf := p.leaf(t, "wrong.example", true, false)
	gateway := newTLSChainGateway(t, p, leaf, false)
	for _, tc := range []struct {
		der  []byte
		want string
	}{{leaf.Certificate[0], ""}, {p.intermediate.Raw, "指纹不匹配"}} {
		raw := fmt.Sprintf("%x", sha256.Sum256(tc.der))
		var pairs []string
		for i := 0; i < len(raw); i += 2 {
			pairs = append(pairs, raw[i:i+2])
		}
		pins, err := ParseFingerprints("SHA256:" + strings.Join(pairs, ":"))
		if err != nil {
			t.Fatal(err)
		}
		c, err := New(Options{Server: "https://vpn.example", Dialer: gateway.dialer, Timeout: 3 * time.Second, Fingerprints: pins})
		if err != nil {
			t.Fatal(err)
		}
		checkTunnelHandshake(t, c, tc.want)
		c.Close()
	}
}
