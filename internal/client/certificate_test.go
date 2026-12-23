package client

import (
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestPinnedGateways(t *testing.T) {
	for _, protocol := range []string{"easyconnect", "atrust", "topsec"} {
		t.Run(protocol, func(t *testing.T) {
			var hits atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); w.WriteHeader(http.StatusForbidden) }))
			defer server.Close()
			base := strings.NewReplacer("easyconnect", protocol, "https://vpn.example.com:10443", server.URL).Replace(minimalConfig)
			pin := fmt.Sprintf("%X", sha256.Sum256(server.Certificate().Raw))
			bad := strings.Repeat("aa", 32)
			for _, v := range []string{"", bad, bad + ", " + pin} {
				path := writeConfig(t, base+"connection: {tls: {fingerprint: '"+v+"'}}\n")
				cfg, err := loadCommandConfig(path, "probe", "", false)
				if err != nil {
					t.Fatal(err)
				}
				hits.Store(0)
				err = runConfigured(t.Context(), &cfg, path, io.Discard, false, nil)
				if v == bad+", "+pin {
					if hits.Load() != 1 {
						t.Fatal(err)
					}
					continue
				}
				certs, ok := gatewayCertificates(err)
				if hits.Load() != 0 || !ok || certs[0].SHA256 != pin || retrySession(err) {
					t.Fatalf("wrong failure %v", err)
				}
			}
		})
	}
}
func TestInvalidFingerprints(t *testing.T) {
	for _, field := range []string{"fingerprint: ' '", "fingerprint: 'xyz'", "fingerprint: '" + strings.Repeat("aa", 32) + ",'", "fingerprint: '" + strings.Repeat("aa", 32) + "', verify: false"} {
		if _, err := loadConfig(writeConfig(t, minimalConfig+"connection: {tls: {"+field+"}}\n")); err == nil {
			t.Fatal(field)
		}
	}
}
