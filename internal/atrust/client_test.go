package atrust

import (
	"context"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
	"uneasyconnect/internal/easyconnect"
)

func TestProbeCertificatePolicy(t *testing.T) {
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"code":0,"data":{"authServerInfoList":[{"authType":"auth/psw","loginDomain":"test"}]}}`))
	}))
	defer s.Close()
	for _, trust := range []bool{false, true} {
		pool := x509.NewCertPool()
		if trust {
			pool.AddCert(s.Certificate())
		}
		c, err := New(easyconnect.Options{Server: s.URL, Dialer: &net.Dialer{}, Timeout: time.Second, RootCAs: pool}, "")
		if err != nil {
			t.Fatal(err)
		}
		_, err = c.Probe(context.Background())
		c.Close()
		if trust && err != nil {
			t.Fatal(err)
		}
		if !trust && err == nil {
			t.Fatal("untrusted certificate accepted")
		}
	}
}
