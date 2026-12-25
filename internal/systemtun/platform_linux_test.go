//go:build linux

package systemtun

import (
	"net/netip"
	"strings"
	"testing"
)

func TestRouteInterfaceLinux(t *testing.T) {
	for response, want := range map[string]string{
		"192.0.2.1 dev uec1 src 198.51.100.1 uid 0": "uec1",
		"local 192.0.2.1 dev lo":                    "lo",
		"dev uec1 dev eth0":                         "", "dev": "", "": "",
	} {
		if got := parseRouteInterface(response); got != want {
			t.Fatalf("route interface %q, want %q", got, want)
		}
	}
}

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

func TestLinuxMatchedPrefix(t *testing.T) {
	ip := netip.MustParseAddr("192.0.2.1")
	for input, want := range map[string]string{
		"192.0.2.1 dev tun0":    "192.0.2.1/32",
		"192.0.2.0/24 dev tun0": "192.0.2.0/24",
		"192.0.2.1/24 dev tun0": "", "default via 192.0.2.2 dev tun0": "",
		"local 192.0.2.1 dev lo": "", "192.0.2.1 dev utun1\n192.0.2.1 dev utun2": "",
	} {
		got := linuxMatchedPrefix(input, ip)
		if want == "" && got.IsValid() || want != "" && got.String() != want {
			t.Fatal(input, got)
		}
	}
}
