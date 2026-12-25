package easyconnect

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

// crypto/tls does not expose the ClientHello session ID to a server.
type timeQueryHelloConn struct {
	net.Conn
	received bytes.Buffer
}

func (c *timeQueryHelloConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.received.Write(p[:n])
	return n, err
}

func TestTimeQueryTLSKeepAlive(t *testing.T) {
	p := newTLSTestPKI(t)
	roots := x509.NewCertPool()
	roots.AddCert(p.root)
	wrongPin := Fingerprints{sha256.Sum256(p.intermediate.Raw): {}}
	for _, tc := range []struct {
		name, hostname string
		pins           Fingerprints
		certError      any // errors.As target, nil for a trusted certificate
	}{
		{"server shutdown", "vpn.example", nil, nil},
		{"wrong hostname", "other.example", nil, new(x509.HostnameError)},
		{"wrong fingerprint", "vpn.example", wrongPin, new(*FingerprintMismatch)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cert := p.leaf(t, tc.hostname, false, false)
			cert.Certificate = append(cert.Certificate, p.intermediate.Raw)
			listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			c, err := New(Options{
				Server: "https://vpn.example", Dialer: tlsTestDialer{listener.Addr().String()},
				RootCAs: roots, Fingerprints: tc.pins, Timeout: 3 * time.Second,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			c.session = wireTestSession

			control, peer := net.Pipe()
			defer peer.Close()
			ctx, cancel := context.WithCancel(t.Context())
			tunnel := &Tunnel{ctx: ctx, cancel: cancel, control: control}
			defer tunnel.Close()
			deadline := time.Now().Add(3 * time.Second)
			if err := listener.SetDeadline(deadline); err != nil {
				t.Fatal(err)
			}
			c.StartKeepAlive(tunnel)
			raw, err := listener.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			if err := raw.SetDeadline(deadline); err != nil {
				t.Fatal(err)
			}
			capture := &timeQueryHelloConn{Conn: raw}
			server := tls.Server(capture, &tls.Config{
				Certificates: []tls.Certificate{cert}, CipherSuites: []uint16{tls.TLS_RSA_WITH_RC4_128_SHA},
				MinVersion: tls.VersionTLS11, MaxVersion: tls.VersionTLS11,
			})
			err = server.Handshake()
			// TLS record header, handshake header, version and random precede
			// the one-byte length and the 32-byte channel marker.
			hello := capture.received.Bytes()
			var marker [32]byte
			copy(marker[:], "TIMQ")
			if len(hello) < 76 || hello[0] != 22 || hello[5] != 1 ||
				hello[43] != 32 || !bytes.Equal(hello[44:76], marker[:]) ||
				bytes.Contains(hello, []byte(wireTestSession)) {
				t.Fatal("unexpected TIMQ ClientHello or exposed session")
			}

			if tc.certError != nil {
				if err == nil {
					t.Fatal("TLS handshake succeeded with an invalid certificate")
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				var req [28]byte
				if _, err := io.ReadFull(server, req[:]); err != nil {
					t.Fatal(err)
				}
				if string(req[:4]) != "TIMQ" || binary.BigEndian.Uint32(req[4:8]) != 4 || string(req[12:]) != wireTestSession {
					t.Fatal("invalid TIMQ connect request")
				}
				var ack [60]byte
				copy(ack[:4], "ACKQ")
				binary.BigEndian.PutUint32(ack[4:8], 3) // Explicit server shutdown.
				copy(ack[8:12], req[8:12])
				if _, err := server.Write(ack[:]); err != nil {
					t.Fatal(err)
				}
			}
			select {
			case err := <-tunnel.SessionErrors():
				if tc.certError != nil {
					if !errors.As(err, tc.certError) {
						t.Fatalf("unexpected TLS rejection: %v", err)
					}
				} else if !errors.Is(err, ErrSessionTerminated) {
					t.Fatalf("unexpected session result: %v", err)
				}
			case <-time.After(time.Until(deadline)):
				t.Fatal("TIMQ did not stop")
			}
			if tunnel.NeedsKeepAliveCheck() {
				t.Fatal("switched to HTTP after a terminal TIMQ result")
			}
		})
	}
}
