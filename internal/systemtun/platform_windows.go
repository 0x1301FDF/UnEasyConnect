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
	"unicode/utf8"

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

// Redirected netsh output can use the Windows OEM code page (e.g. CP936).
func commandText(out []byte) string {
	if !utf8.Valid(out) {
		const cpOEM = 1
		buf := make([]uint16, len(out))
		if n, err := windows.MultiByteToWideChar(cpOEM, 0, &out[0], int32(len(out)), &buf[0], int32(len(buf))); err == nil && n > 0 {
			return strings.TrimSpace(windows.UTF16ToString(buf[:n]))
		}
	}
	return strings.TrimSpace(string(out))
}

func command(name string, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := backgroundCommand(ctx, name, args...).CombinedOutput()
	if err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("%s: %w", name, ctx.Err())
		}
		return fmt.Errorf("%s: %w: %s", name, err, commandText(out))
	}
	return nil
}
func CheckSupport() error { return nil } // Wintun creation reports missing driver or elevation.
var deviceSequence atomic.Uint64

func createDevice(ip netip.Addr, p Plan) (d tun.Device, name string, err error) {
	if err = ensureWintun(); err != nil {
		err = windowsSetupError("wintun", "加载 Wintun", err)
		return
	}
	d, err = tun.CreateTUN(fmt.Sprintf("UnEasyConnect-%d-%d", os.Getpid(), deviceSequence.Add(1)), 1400)
	if err != nil {
		err = windowsSetupError("adapter", "创建 Wintun 虚拟网卡", err)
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
		err = windowsSetupError("adapter", "读取虚拟网卡名称", err)
		return
	}
	if err = command("netsh", "interface", "ipv4", "set", "address", "name="+name, "source=static", "address="+ip.String(), "mask=255.255.255.255", "store=active"); err != nil {
		err = windowsSetupError("address", "设置虚拟 IP "+ip.String(), err)
		return
	}
	for _, r := range p.Routes {
		if err = command("netsh", "interface", "ipv4", "add", "route", "prefix="+r.String(), "interface="+name, "store=active"); err != nil {
			err = windowsSetupError("route", "添加路由 "+r.String(), err)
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
	cleanup, err := configureWindowsDNS(name, p)
	return cleanup, windowsSetupError("dns", "配置系统 DNS", err)
}
func configureWindowsDNS(name string, p Plan) (func() error, error) {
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
