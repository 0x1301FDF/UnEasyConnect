package atrust

import (
	"crypto/sha256"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"uneasyconnect/internal/atrustref/internal/ping"
	"uneasyconnect/internal/easyconnect"
)

func TestParseResourceSeparatesWANAndLANNodes(t *testing.T) {
	client := NewClient(ClientOptions{})
	client.serverAddress = "vpn.example.com"
	resource := []byte(`{
		"data": {
			"appList": {
				"data": {
					"config": {
						"nodeGroupConf": {
							"majorNodeGroup": {"id": "group"},
							"nodeGroupList": [{
								"id": "group",
								"addressInfo": [
									{"address": "wan.example.com:441", "type": "wan"},
									{"address": "lan.example.com:441", "type": "lan"}
								]
							}]
						}
					}
				}
			}
		}
	}`)

	if err := client.parseResource(resource); err != nil {
		t.Fatalf("parseResource() error = %v", err)
	}
	if got, want := client.NodeGroups["group"].WAN, []string{"wan.example.com:441"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("WAN nodes = %v, want %v", got, want)
	}
	if got, want := client.NodeGroups["group"].LAN, []string{"lan.example.com:441"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("LAN nodes = %v, want %v", got, want)
	}
}

func TestNodeProbeScoreAcceptsPartialReachabilityWithLossPenalty(t *testing.T) {
	target := &ping.Target{Counter: 3, Timeout: time.Second}
	partial := &ping.Result{Counter: 3, SuccessCounter: 2, TotalDuration: 40 * time.Millisecond, Target: target}
	stable := &ping.Result{Counter: 3, SuccessCounter: 3, TotalDuration: 150 * time.Millisecond, Target: target}
	partialScore, reachable := nodeProbeScore(partial)
	if !reachable {
		t.Fatal("partially reachable node was rejected")
	}
	stableScore, reachable := nodeProbeScore(stable)
	if !reachable {
		t.Fatal("stable node was rejected")
	}
	if partialScore <= stableScore {
		t.Fatalf("partial score %s should be worse than stable score %s", partialScore, stableScore)
	}
	if _, reachable := nodeProbeScore(&ping.Result{Counter: 3, Target: target}); reachable {
		t.Fatal("unreachable node was accepted")
	}
}

type pinTestDialer struct{ net.Dialer }

func (*pinTestDialer) ExcludeIP(net.IP) {}

func TestNodeProbeChecksPins(t *testing.T) {
	server := httptest.NewTLSServer(http.NotFoundHandler())
	defer server.Close()
	addr := server.Listener.Addr().String()
	expected := sha256.Sum256(server.Certificate().Raw)
	for _, hash := range [][32]byte{expected, {}} {
		opts := easyconnect.Options{Fingerprints: easyconnect.Fingerprints{hash: {}}}
		c := NewClient(ClientOptions{TLSConfig: opts.GatewayTLSConfig(), UnderlayDialer: &pinTestDialer{}})
		c.NodeGroups = map[string]NodeGroup{"group": {WAN: []string{addr}}}
		_, err := c.measureLine(t.Context(), nodeLine{addr, addr}, 1)
		c.Close()
		if hash == expected {
			if err != nil {
				t.Fatal(err)
			}
		} else {
			var mismatch *easyconnect.FingerprintMismatch
			if !errors.As(err, &mismatch) {
				t.Fatal(err)
			}
		}
	}
}
