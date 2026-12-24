package client

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	ref "uneasyconnect/internal/atrustref/client/atrust"
	"uneasyconnect/internal/easyconnect"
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

type recordCertificateUI struct {
	requests  []CertificateRequest
	selection []int
	saves     int
}

func (ui *recordCertificateUI) ConfirmCertificates(_ context.Context, _ string, req CertificateRequest) []int {
	ui.requests = append(ui.requests, req)
	return ui.selection
}

func (ui *recordCertificateUI) CertificateSaved(string, ProfileFile) { ui.saves++ }

func TestCertificateSelection(t *testing.T) {
	mixed := []CertificateEntry{{}, {Changed: true}, {}}
	for _, tc := range []struct {
		answer  string
		entries []CertificateEntry
		want    []int
		invalid bool
	}{
		{"all", []CertificateEntry{{}, {}}, []int{0, 1}, false},
		{" ALL ", mixed, []int{0, 2}, false},
		{"all", []CertificateEntry{{Changed: true}, {Changed: true}}, nil, true},
		{"2, 3", mixed, []int{1, 2}, false},
		{"  ", mixed, nil, false},
		{"all,2", mixed, nil, true},
		{"1,4", mixed, nil, true},
	} {
		got, err := certificateSelection(tc.answer, tc.entries)
		if !slices.Equal(got, tc.want) || (err != nil) != tc.invalid {
			t.Errorf("answer %q: got %v, %v", tc.answer, got, err)
		}
	}
}

func TestCertificateBatch(t *testing.T) {
	const first, second = "node.example:441", "backup.example:441"
	old := strings.Repeat("a1", 32)
	pinA, pinB := strings.Repeat("BB", 32), strings.Repeat("CC", 32)
	node := func(addr, pin string) error {
		return &ref.NodeTLSError{Address: addr, Err: &easyconnect.FingerprintMismatch{Certificates: []easyconnect.GatewayCertificate{{SHA256: pin}}}}
	}
	failures := errors.Join(node(first, pinA), node(first, pinA), node(second, pinA), node(first, pinB))
	for _, scenario := range []string{"accept", "cancel", "conflict", "invalid", "external"} {
		t.Run(scenario, func(t *testing.T) {
			draft := strings.Replace(minimalConfig, "protocol: easyconnect", "protocol: atrust\n  atrust:\n    tunnel_fingerprints:\n      "+first+": '"+old+"' # keep", 1)
			if scenario == "external" {
				t.Setenv("UEC_TEST_PIN", old)
				draft = strings.Replace(draft, "# keep", "# keep\n      "+second+": {env: UEC_TEST_PIN}", 1)
			}
			path := writeConfig(t, draft)
			cfg, err := loadConfig(path)
			if err != nil {
				t.Fatal(err)
			}
			ui := &recordCertificateUI{selection: []int{0, 1, 2}}
			cfg.session = &session{manager: &Manager{CertificateUI: ui}}
			switch scenario {
			case "cancel":
				ui.selection = nil
			case "invalid":
				ui.selection = []int{0, 3}
			case "conflict":
				draft += "# other edit\n"
				if err := os.WriteFile(path, []byte(draft), 0600); err != nil {
					t.Fatal(err)
				}
			}
			err = cfg.confirmGateway(t.Context(), failures)
			if len(ui.requests) != 1 || len(ui.requests[0].Entries) != 3 || !ui.requests[0].Entries[0].Changed {
				t.Fatal("expected one prompt with three distinct address and fingerprint pairs")
			}
			after, e := os.ReadFile(path)
			if e != nil {
				t.Fatal(e)
			}
			if scenario != "accept" {
				if err == nil || ui.saves != 0 || string(after) != draft {
					t.Fatal("partial or unapproved write", err)
				}
				return
			}
			if err != nil || ui.saves != 1 || !strings.Contains(string(after), "# keep") {
				t.Fatal("expected one atomic save", err)
			}
			f, err := OpenProfile(path)
			if err != nil {
				t.Fatal(err)
			}
			pins := f.VPN.ATrust.TunnelFingerprints
			if len(cfg.fingerprints) > 0 || pins[first] != old+", "+pinA+", "+pinB || pins[second] != pinA {
				t.Fatal("incorrect pin scope or duplicate", pins)
			}
			if err = cfg.confirmGateway(t.Context(), node(second, pinB)); err == nil || retrySession(err) || len(ui.requests) != 1 || ui.saves != 1 {
				t.Fatal("a new leaf after retry must stop without further approval", err)
			}
		})
	}
}
