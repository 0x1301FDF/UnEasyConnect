//go:build windows

package systemtun

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/tun"
)

func backgroundCommand(ctx context.Context, name string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: windows.CREATE_NO_WINDOW,
	}
	return cmd
}

func command(name string, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := backgroundCommand(ctx, name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %w: %s", name, err, strings.TrimSpace(string(out)))
	}
	return nil
}
func CheckSupport() error { return nil } // Wintun creation reports missing driver or elevation.
var deviceSequence atomic.Uint64

func createDevice(ip netip.Addr, p Plan) (d tun.Device, name string, err error) {
	if err = ensureWintun(); err != nil {
		return
	}
	d, err = tun.CreateTUN(fmt.Sprintf("UnEasyConnect-%d-%d", os.Getpid(), deviceSequence.Add(1)), 1400)
	if err != nil {
		return
	}
	ok := false
	defer func() {
		if !ok {
			d.Close()
		}
	}()
	name, err = d.Name()
	if err != nil {
		return
	}
	if err = command("netsh", "interface", "ipv4", "set", "address", "name="+name, "source=static", "address="+ip.String(), "mask=255.255.255.255", "store=active"); err != nil {
		return
	}
	for _, r := range p.Routes {
		if err = command("netsh", "interface", "ipv4", "add", "route", "prefix="+r.String(), "interface="+name, "store=active"); err != nil {
			return
		}
	}
	ok = true
	return
}
func AddRoute(name string, ip netip.Addr) error {
	return command("netsh", "interface", "ipv4", "add", "route", "prefix="+ip.String()+"/32", "interface="+name, "store=active")
}
func configureDNS(name string, p Plan) (func() error, error) {
	if len(p.Mappings) > 0 {
		if err := nrpt("recover", "", "", nil); err != nil {
			return nil, err
		}
	}
	if len(p.Domains) > 0 && len(p.DNS) > 0 {
		// The interface name is generated locally; domains were validated by Normalize.
		marker := "UnEasyConnect-" + name
		cleanup := func() error {
			return command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "Get-DnsClientNrptRule | Where-Object { $_.DisplayName -eq '"+marker+"' } | Remove-DnsClientNrptRule -Force")
		}
		servers := []string{}
		for _, ip := range p.DNS {
			servers = append(servers, "'"+ip.String()+"'")
		}
		for _, domain := range p.Domains {
			var namespaces []string
			if !slices.Contains(p.Mappings, domain) {
				namespaces = append(namespaces, "'"+domain+"'")
			}
			if !slices.Contains(p.Mappings, "."+domain) {
				namespaces = append(namespaces, "'."+domain+"'")
			}
			if len(namespaces) == 0 {
				continue
			}
			namespace := strings.Join(namespaces, ",")
			script := "Add-DnsClientNrptRule -Namespace " + namespace + " -NameServers " + strings.Join(servers, ",") + " -DisplayName '" + marker + "' -ErrorAction Stop"
			if err := command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script); err != nil {
				cleanup()
				return nil, err
			}
		}
		return cleanup, nil
	}

	cleanup := func() error {
		return command("netsh", "interface", "ipv4", "delete", "dnsservers", "name="+name, "all")
	}
	if len(p.DNS) == 0 {
		return func() error { return nil }, nil
	}
	for i, ip := range p.DNS {
		verb := "add"
		if i == 0 {
			verb = "set"
		}
		args := []string{"interface", "ipv4", verb, "dnsservers", "name=" + name, "address=" + ip.String(), "validate=no"}
		if i == 0 {
			args = append(args, "source=static")
		}
		if err := command("netsh", args...); err != nil {
			cleanup()
			return nil, err
		}
	}
	return cleanup, nil
}
