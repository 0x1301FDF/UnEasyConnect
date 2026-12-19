//go:build darwin

package systemtun

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"testing"
	"time"
	"uneasyconnect/internal/mappingdns"
)

func TestTemporaryDNS(t *testing.T) {
	s := dnsScript("State:/Network/Service/UnEasyConnect-utun9/DNS", Plan{DNS: []netip.Addr{netip.MustParseAddr("10.0.0.53")}, Domains: []string{"internal.example"}})
	if !strings.Contains(s, " temporary\n") || !strings.Contains(s, "SupplementalMatchDomains * internal.example") || strings.Contains(s, "quit") {
		t.Fatal(s)
	}
}

func TestMappingDNSUsesSeparateLoopbackPort(t *testing.T) {
	script := dnsScript("State:/Network/Service/UnEasyConnect-utun9-Hosts/DNS", Plan{DNS: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Domains: []string{"app.internal"}}, 54321)
	for _, want := range []string{"ServerAddresses * 127.0.0.1", "ServerPort # 54321", "SupplementalMatchDomains * app.internal", "SearchOrder # 100000", "-Hosts/DNS temporary"} {
		if !strings.Contains(script, want) {
			t.Fatal(script)
		}
	}
	if strings.Contains(script, "MatchDomains * \"\"") {
		t.Fatal("mapping resolver claimed all domains")
	}
}

// Opt in on a disposable/admin macOS session; changes only one unique .invalid
// supplemental resolver and removes it through the production cleanup path.
func TestSystemMappingDNSIntegration(t *testing.T) {
	if os.Getenv("UNEASYCONNECT_TEST_SYSTEM_DNS") != "1" {
		t.Skip("set UNEASYCONNECT_TEST_SYSTEM_DNS=1 and run as root for macOS resolver integration")
	}
	if os.Geteuid() != 0 {
		t.Fatal("system DNS integration requires root")
	}
	name := fmt.Sprintf("test-%d", os.Getpid())
	domain := fmt.Sprintf("test-%d-%d.uneasyconnect.invalid", os.Getpid(), time.Now().UnixNano())
	server, err := mappingdns.Start(context.Background(), map[string][]netip.Addr{domain: {netip.MustParseAddr("10.254.254.254")}}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	cleanup, err := ConfigureMappingDNS(name, server.Address(), []string{domain}, Plan{})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	requireSystemDNSMapping(t, domain)
	if err = cleanup(); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, "/usr/sbin/scutil")
	cmd.Stdin = strings.NewReader("show State:/Network/Service/UnEasyConnect-" + name + "-Hosts/DNS\nquit\n")
	output, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(output), "No such key") {
		t.Fatalf("temporary DNS key survived cleanup: %s (%v)", output, err)
	}
}

type systemDNSHelperInfo struct {
	Name    string
	Domain  string
	Address string
}

func TestSystemMappingDNSHelper(t *testing.T) {
	if os.Getenv("UNEASYCONNECT_DNS_HELPER") != "1" {
		t.Skip("subprocess helper")
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	name := fmt.Sprintf("exit-test-%d", os.Getpid())
	domain := fmt.Sprintf("exit-%d-%d.uneasyconnect.invalid", os.Getpid(), time.Now().UnixNano())
	server, err := mappingdns.Start(ctx, map[string][]netip.Addr{domain: {netip.MustParseAddr("10.254.254.254")}}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	cleanup, err := ConfigureMappingDNS(name, server.Address(), []string{domain}, Plan{})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if err := json.NewEncoder(os.Stdout).Encode(systemDNSHelperInfo{name, domain, server.Address().String()}); err != nil {
		t.Fatal(err)
	}
	<-ctx.Done()
}

func TestSystemMappingDNSProcessExit(t *testing.T) {
	if os.Getenv("UNEASYCONNECT_TEST_SYSTEM_DNS") != "1" {
		t.Skip("opt-in administrator integration test")
	}
	if os.Geteuid() != 0 {
		t.Fatal("system DNS integration requires root")
	}
	for _, mode := range []string{"interrupt", "kill"} {
		t.Run(mode, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run=^TestSystemMappingDNSHelper$", "-test.timeout=30s")
			cmd.Env = append(os.Environ(), "UNEASYCONNECT_DNS_HELPER=1")
			output, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			cmd.Stderr = os.Stderr
			if err = cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() { cmd.Process.Kill(); cmd.Wait() }()
			ready := make(chan systemDNSHelperInfo, 1)
			go func() {
				var info systemDNSHelperInfo
				if json.NewDecoder(output).Decode(&info) == nil {
					ready <- info
				}
			}()
			var info systemDNSHelperInfo
			select {
			case info = <-ready:
			case <-time.After(10 * time.Second):
				t.Fatal("helper DNS setup did not complete")
			}
			requireSystemDNSMapping(t, info.Domain)
			sig := os.Signal(os.Interrupt)
			if mode == "kill" {
				sig = os.Kill
			}
			if err := cmd.Process.Signal(sig); err != nil {
				t.Fatal(err)
			}
			err = cmd.Wait()
			if mode == "interrupt" && err != nil {
				t.Fatal(err)
			}
			deadline := time.Now().Add(5 * time.Second)
			for {
				check := exec.Command("/usr/sbin/scutil")
				check.Stdin = strings.NewReader("show State:/Network/Service/UnEasyConnect-" + info.Name + "-Hosts/DNS\nquit\n")
				result, err := check.CombinedOutput()
				if err == nil && strings.Contains(string(result), "No such key") {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("DNS key survived %s: %s (%v)", mode, result, err)
				}
				time.Sleep(50 * time.Millisecond)
			}
			conn, err := net.DialTimeout("tcp", info.Address, time.Second)
			if err == nil {
				conn.Close()
				t.Fatal("DNS listener survived process exit")
			}
		})
	}
}

// A dynamic-store key can exist before mDNSResponder applies its supplemental
// resolver. Wait for the OS consumer, rather than assuming scutil -w is enough.
func requireSystemDNSMapping(t *testing.T, domain string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for {
		output, err := exec.CommandContext(ctx, "/usr/bin/dscacheutil", "-q", "host", "-a", "name", domain).CombinedOutput()
		if err == nil && strings.Contains(string(output), "10.254.254.254") {
			t.Log("macOS system resolver returned mapped IPv4")
			return
		}
		if ctx.Err() != nil {
			t.Fatalf("system resolver did not apply mapping: %s (%v)", output, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}
