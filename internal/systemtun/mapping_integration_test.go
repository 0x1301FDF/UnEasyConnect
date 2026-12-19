//go:build linux || windows

package systemtun

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"

	"uneasyconnect/internal/mappingdns"
)

// Opt in on an elevated test machine. Never change an existing link's DNS.
func TestSystemMappingDNSIntegration(t *testing.T) {
	if os.Getenv("UNEASYCONNECT_TEST_SYSTEM_DNS") != "1" {
		t.Skip("opt-in administrator integration test")
	}
	name := fmt.Sprintf("uect%d", os.Getpid())
	domain := fmt.Sprintf("uec-%d.example.test", time.Now().UnixNano())
	ip := netip.MustParseAddr("10.254.254.254")
	if runtime.GOOS == "linux" {
		if err := command("ip", "link", "add", name, "type", "dummy"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := command("ip", "link", "delete", name); err != nil {
				t.Error(err)
			}
		})
		if err := command("ip", "address", "add", "192.0.2.254/32", "dev", name); err != nil {
			t.Fatal(err)
		}
		if err := command("ip", "link", "set", name, "up"); err != nil {
			t.Fatal(err)
		}
	}
	server, err := mappingdns.StartTUN(t.Context(), map[string][]netip.Addr{domain: {ip}}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	cleanup, err := ConfigureMappingDNS(name, server.Address(), []string{domain}, Plan{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := cleanup(); err != nil {
			t.Error(err)
		}
	})
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "resolvectl", "query", "-4", domain)
	if runtime.GOOS == "windows" {
		cmd = exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "(Resolve-DnsName -DnsOnly -Type A -Name '"+domain+"' -ErrorAction Stop).IPAddress")
	}
	if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(out), ip.String()) {
		t.Fatalf("system lookup: %v %s", err, out)
	}
}
