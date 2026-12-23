package topsec

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"gitee.com/Trisia/gotlcp/tlcp"
	"github.com/emmansun/gmsm/sm2"
	"github.com/emmansun/gmsm/smx509"
	"io"
	"math/big"
	"net"
	"os"
	"testing"
	"time"
	"uneasyconnect/internal/easyconnect"
)

type pipeDialer struct {
	peer    net.Conn
	address string
}

func (d *pipeDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	d.address = address
	a, b := net.Pipe()
	d.peer = b
	return a, nil
}
func TestTLCPDeadlineAndConfig(t *testing.T) {
	cfg, e := TLCPConfig(nil, false)
	if e != nil || cfg.InsecureSkipVerify {
		t.Fatal(cfg, e)
	}
	if _, e = TLCPConfig([]byte("invalid"), false); e == nil {
		t.Fatal("accepted invalid CA")
	}
	d := &pipeDialer{}
	start := time.Now()
	_, e = DialTLCP(context.Background(), d, "vpn.example:8443", 30*time.Millisecond, cfg)
	if e == nil || time.Since(start) > time.Second {
		t.Fatal("handshake failed to time out", e)
	}
	if d.address != "vpn.example:8443" || cfg.ServerName != "" {
		t.Fatal("dialer bypassed or caller configuration changed")
	}
	if d.peer != nil {
		defer d.peer.Close()
		d.peer.SetReadDeadline(time.Now().Add(time.Second))
		b := make([]byte, 1)
		if _, e = d.peer.Read(b); errors.Is(e, context.DeadlineExceeded) || e == nil {
			t.Fatal("connection not closed")
		}
	}
}

func TestTLCPVerifiedDataExchange(t *testing.T) {
	caKey, err := sm2.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := smx509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	certs := make([]tlcp.Certificate, 2)
	for i := range certs {
		key, err := sm2.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(int64(i + 2)), DNSNames: []string{"vpn.example"}, NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageDataEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		der, err := smx509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		certs[i] = tlcp.Certificate{Certificate: [][]byte{der, caDER}, PrivateKey: key}
	}
	sign := sha256.Sum256(certs[0].Certificate[0])
	enc := sha256.Sum256(certs[1].Certificate[0])
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	for _, tc := range []struct {
		name   string
		roots  []byte
		wantOK bool
		pins   easyconnect.Fingerprints
	}{{"vpn.example", caPEM, true, nil}, {"wrong.example", caPEM, false, nil}, {"vpn.example", nil, false, nil},
		{"other.example", nil, true, easyconnect.Fingerprints{sign: {}, enc: {}}},
		{"vpn.example", caPEM, false, easyconnect.Fingerprints{sign: {}}},
		{"vpn.example", caPEM, false, easyconnect.Fingerprints{enc: {}}}} {
		t.Run(fmt.Sprintf("%s-trusted-%t", tc.name, len(tc.roots) > 0), func(t *testing.T) {
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			done := make(chan error, 1)
			go func() {
				raw, e := l.Accept()
				if e != nil {
					done <- e
					return
				}
				defer raw.Close()
				raw.SetDeadline(time.Now().Add(2 * time.Second))
				s := tlcp.Server(raw, &tlcp.Config{Certificates: certs, CipherSuites: []uint16{tlcp.ECC_SM4_CBC_SM3}})
				if e = s.Handshake(); e == nil {
					b := make([]byte, 4)
					if _, e = io.ReadFull(s, b); e == nil {
						_, e = s.Write(b)
					}
				}
				done <- e
			}()
			client := Client{opts: easyconnect.Options{Fingerprints: tc.pins}}
			cfg, e := client.gatewayTLCPConfig(tc.roots)
			if e != nil {
				t.Fatal(e)
			}
			cfg.ServerName = tc.name
			c, e := DialTLCP(context.Background(), &net.Dialer{}, l.Addr().String(), time.Second, cfg)
			if !tc.wantOK && len(tc.pins) > 0 {
				var mismatch *easyconnect.FingerprintMismatch
				if !errors.As(e, &mismatch) || len(mismatch.Certificates) != 1 {
					t.Fatalf("expected one missing pin: %v", e)
				}
			}
			if (e == nil) != tc.wantOK {
				t.Fatalf("handshake error=%v want success=%v", e, tc.wantOK)
			}
			if e == nil {
				c.SetDeadline(time.Now().Add(time.Second))
				if _, e = c.Write([]byte("test")); e != nil {
					t.Fatal(e)
				}
				b := make([]byte, 4)
				if _, e = io.ReadFull(c, b); e != nil || string(b) != "test" {
					t.Fatal(string(b), e)
				}
				c.Close()
			}
			<-done
		})
	}
}

// Opt-in handshake-only integration check; never sends account credentials.
func TestTLCPGateway(t *testing.T) {
	addr := os.Getenv("TOPSEC_TEST_ADDR")
	if addr == "" {
		t.Skip("set TOPSEC_TEST_ADDR for an authorized gateway")
	}
	var ca []byte
	var e error
	if path := os.Getenv("TOPSEC_TEST_CA"); path != "" {
		ca, e = os.ReadFile(path)
		if e != nil {
			t.Fatal(e)
		}
	}
	cfg, e := TLCPConfig(ca, os.Getenv("TOPSEC_TEST_INSECURE") == "1")
	if e != nil {
		t.Fatal(e)
	}
	c, e := DialTLCP(context.Background(), &net.Dialer{}, addr, 10*time.Second, cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	s := c.ConnectionState()
	t.Logf("version=0x%04x cipher=0x%04x peer_certificates=%d verified=%t", s.Version, s.CipherSuite, len(s.PeerCertificates), len(s.VerifiedChains) > 0)
}
