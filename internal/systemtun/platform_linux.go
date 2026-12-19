//go:build linux

package systemtun

import (
	"context"
	"errors"
	"fmt"
	"golang.zx2c4.com/wireguard/tun"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"time"
)

func command(name string, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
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
func createDevice(ip netip.Addr, p Plan) (d tun.Device, name string, err error) {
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
	for _, r := range p.Routes {
		if err = command("ip", "route", "add", r.String(), "dev", name); err != nil {
			return
		}
	}
	ok = true
	return
}
func AddRoute(name string, ip netip.Addr) error {
	return command("ip", "route", "add", ip.String()+"/32", "dev", name)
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
