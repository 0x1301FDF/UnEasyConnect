//go:build linux

package systemtun

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/tun"
)

func command(name string, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(cmd.Environ(), "LC_ALL=C")
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		return fmt.Errorf("%s: %w: %s", name, err, strings.TrimSpace(string(out)))
	}
	return nil
}
func CheckSupport() error {
	if os.Geteuid() != 0 {
		return errors.New("Linux TUN requires root")
	}
	_, err := exec.LookPath("ip")
	return err
}
func createDevice(ip netip.Addr, _ Plan) (d tun.Device, name string, err error) {
	if err = CheckSupport(); err != nil {
		return
	}
	d, err = tun.CreateTUN("uec%d", 1400)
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
	if err = command("ip", "address", "add", ip.String()+"/32", "dev", name); err != nil {
		return
	}
	if err = command("ip", "link", "set", "dev", name, "up"); err != nil {
		return
	}
	ok = true
	return
}
func lookupInterface(ctx context.Context, ip netip.Addr) (string, error) {
	b, err := exec.CommandContext(ctx, "ip", "-4", "-o", "route", "get", ip.String()).Output()
	if err != nil {
		return "", err
	}
	return parseRouteInterface(string(b)), nil
}

func parseRouteInterface(text string) string {
	var name string
	fields := strings.Fields(text)
	for i, field := range fields {
		if field == "dev" {
			if i+1 >= len(fields) || name != "" {
				return ""
			}
			name = fields[i+1]
		}
	}
	return name
}

func configureDNS(name string, p Plan) (func() error, error) {
	noop := func() error { return nil }
	// One resolver per link handles both exact mappings and VPN DNS.
	if len(p.Mappings) != 0 || len(p.DNS) == 0 {
		return noop, nil
	}
	if _, err := exec.LookPath("resolvectl"); err != nil {
		return nil, errors.New("Linux automatic DNS requires systemd-resolved/resolvectl; set network.dns.mode: disabled and configure DNS manually")
	}
	cleanup := func() error { return command("resolvectl", "revert", name) }
	args := []string{"dns", name}
	for _, ip := range p.DNS {
		args = append(args, ip.String())
	}
	if err := command("resolvectl", args...); err != nil {
		cleanup()
		return nil, err
	}
	args = []string{"domain", name}
	if len(p.Domains) == 0 {
		args = append(args, "~.")
	} else {
		for _, d := range p.Domains {
			args = append(args, "~"+d)
		}
	}
	if err := command("resolvectl", args...); err != nil {
		cleanup()
		return nil, err
	}
	return cleanup, nil
}

func ConfigureMappingDNS(name string, address netip.AddrPort, domains []string, p Plan) (func() error, error) {
	if _, err := exec.LookPath("resolvectl"); err != nil {
		return nil, errors.New("Linux TUN host mappings require systemd-resolved and resolvectl with DNS port support")
	}
	return installResolved(name, address, domains, p, command)
}
