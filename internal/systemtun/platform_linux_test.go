//go:build linux

package systemtun

import (
	"net/netip"
	"strings"
	"testing"
)

func TestMissingResolvectlGuidance(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	cleanup, err := configureDNS("uec-test", Plan{DNS: []netip.Addr{netip.MustParseAddr("10.0.0.53")}})
	if err == nil || !strings.Contains(err.Error(), "network.dns.mode: disabled") {
		t.Fatalf("expected supported DNS configuration guidance, got %v", err)
	}
	if cleanup != nil {
		t.Fatal("unexpected cleanup before DNS was configured")
	}
	if cleanup, err = configureDNS("uec-test", Plan{}); err != nil || cleanup == nil {
		t.Fatalf("disabled DNS should not require resolvectl: %v", err)
	}
}
