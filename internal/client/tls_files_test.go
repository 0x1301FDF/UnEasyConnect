package client

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCertificatePreflight(t *testing.T) {
	path := writeConfig(t, minimalConfig)
	f, err := OpenProfile(path)
	if err != nil {
		t.Fatal(err)
	}
	put := func(name, kind string, der []byte) {
		if err := os.WriteFile(filepath.Join(filepath.Dir(path), name), pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}), 0600); err != nil {
			t.Fatal(err)
		}
	}
	issue := func(cert, key string, offset time.Duration) {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now().Add(offset)
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
		if err != nil {
			t.Fatal(err)
		}
		put(cert, "CERTIFICATE", der)
		der, err = x509.MarshalPKCS8PrivateKey(priv)
		if err != nil {
			t.Fatal(err)
		}
		put(key, "PRIVATE KEY", der)
	}
	issue("valid.pem", "valid.key", 0)
	issue("expired.pem", "expired.key", -24*time.Hour)
	issue("future.pem", "future.key", 24*time.Hour)
	f.VPN.EasyConnect = &EasyConnectOptions{}
	for _, tc := range []struct{ ca, cert, key, want string }{
		{"missing.pem", "", "", "missing.pem"}, {"expired.pem", "", "", "connection.tls.ca"},
		{"", "valid.pem", "expired.key", "匹配"}, {"", "expired.pem", "expired.key", "有效期"}, {"", "future.pem", "future.key", "有效期"},
		{"valid.pem", "valid.pem", "valid.key", ""},
	} {
		f.Connection.TLS.CA = tc.ca
		f.VPN.EasyConnect.Certificate.Cert = tc.cert
		f.VPN.EasyConnect.Certificate.Key = tc.key
		err = f.Save(path)
		if tc.want == "" {
			if err != nil {
				t.Fatal(err)
			}
		} else if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatal(tc, err)
		}
	}
	if err := os.Remove(filepath.Join(filepath.Dir(path), "valid.key")); err != nil {
		t.Fatal(err)
	}
	if err := Run(t.Context(), []string{"debug", "probe", "-config", path}, os.Stderr); err == nil || !strings.Contains(err.Error(), "valid.key") {
		t.Fatal(err)
	}
}
