package client

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"runtime"
	"strings"
	"time"

	"uneasyconnect/internal/easyconnect"
	"uneasyconnect/internal/systemtun"
)

func underlayIPs(ctx context.Context, raw string) ([]netip.Addr, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	host := u.Hostname()
	if ip, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{ip}, nil
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
	if err != nil {
		return nil, fmt.Errorf("resolve underlay endpoint: %w", err)
	}
	return ips, nil
}
func tunPlan(ctx context.Context, c vpnClient, routes, dns, domains, exclude, underlay string) (systemtun.Plan, error) {
	var p systemtun.Plan
	resources, resourceErr := c.Resources()
	if routes == "auto" {
		if resourceErr != nil {
			return p, resourceErr
		}
		p.Routes = resources.Routes
		p.Bypass = resources.Bypass
	} else {
		var err error
		p.Routes, err = systemtun.ParsePrefixes(routes)
		if err != nil {
			return p, err
		}
	}
	if dns == "auto" {
		if resourceErr != nil {
			return p, resourceErr
		}
		p.DNS = resources.DNS
	} else {
		for _, v := range strings.Split(dns, ",") {
			if v == "" {
				continue
			}
			ip, err := netip.ParseAddr(strings.TrimSpace(v))
			if err != nil {
				return p, err
			}
			p.DNS = append(p.DNS, ip)
		}
	}
	if domains != "" {
		p.Domains = strings.Split(domains, ",")
	}
	var err error
	p.Exclude, err = underlayIPs(ctx, underlay)
	if err != nil {
		return p, err
	}
	for _, v := range strings.Split(exclude, ",") {
		if strings.TrimSpace(v) == "" {
			continue
		}
		ip, err := netip.ParseAddr(strings.TrimSpace(v))
		if err != nil {
			return p, fmt.Errorf("-exclude needs literal IP addresses: %w", err)
		}
		p.Exclude = append(p.Exclude, ip)
	}
	return systemtun.Normalize(p)
}

type tunRuntimeSession struct {
	name   string
	close  func() error
	errors <-chan error
}
type tunRuntime struct {
	open     func(netip.Addr, systemtun.PacketTunnel, systemtun.Plan) (tunRuntimeSession, error)
	hosts    func(context.Context, vpnClient, *easyconnect.Tunnel, string, systemtun.Plan, map[string][]netip.Addr) (func() error, <-chan error, error)
	addRoute func(string, netip.Addr) error
	ticks    <-chan time.Time
}

func runTUN(ctx context.Context, c vpnClient, t *easyconnect.Tunnel, p systemtun.Plan, hosts map[string][]netip.Addr, out io.Writer, ready func(), owner *session) (err error) {
	claim := p
	if runtime.GOOS == "darwin" {
		resources, _ := c.Resources()
		prepared, domains, e := prepareTUNHosts(p, t.IP, resources.Hosts, hosts)
		if e != nil {
			return &stopReconnectError{e}
		}
		hosts = prepared
		claim.Mappings = domains
	}
	if e := owner.reserve(t.IP, claim); e != nil {
		return &stopReconnectError{e}
	}
	ticker := time.NewTicker(60 * time.Second)
	defer ticker.Stop()
	return runTUNRuntime(ctx, c, t, p, hosts, out, ready, tunRuntime{
		open: func(ip netip.Addr, transport systemtun.PacketTunnel, plan systemtun.Plan) (tunRuntimeSession, error) {
			session, err := systemtun.Open(ip, transport, plan)
			if err != nil {
				return tunRuntimeSession{}, err
			}
			return tunRuntimeSession{session.Name, session.Close, session.Errors()}, nil
		},
		hosts:    startTUNHosts,
		addRoute: func(name string, ip netip.Addr) error { return owner.addRoute(name, ip, systemtun.AddRoute) },
		ticks:    ticker.C,
	})
}

func runTUNRuntime(ctx context.Context, c vpnClient, t *easyconnect.Tunnel, p systemtun.Plan, hosts map[string][]netip.Addr, out io.Writer, ready func(), runtime tunRuntime) (err error) {
	if t.Policy != nil {
		t.Policy.SetDNS(p.DNS)
	}
	session, err := runtime.open(t.IP, t, p)
	if err != nil {
		return &stopReconnectError{err}
	}
	if t.Policy != nil {
		added := map[netip.Addr]bool{}
		t.Policy.SetRouteHandler(func(ip netip.Addr) error {
			for _, e := range p.Exclude {
				if ip == e {
					return fmt.Errorf("domain resolves to excluded VPN underlay")
				}
			}
			for _, r := range p.Routes {
				if r.Contains(ip) {
					return nil
				}
			}
			if added[ip] {
				return nil
			}
			if err := runtime.addRoute(session.name, ip); err != nil {
				return err
			}
			added[ip] = true
			return nil
		})
		defer t.Policy.SetRouteHandler(nil)
	}
	defer func() { err = joinCleanup(err, session.close()) }()
	closeHosts, hostErrors, err := runtime.hosts(ctx, c, t, session.name, p, hosts)
	if err != nil {
		return &stopReconnectError{err}
	}
	defer func() { err = joinCleanup(err, closeHosts()) }()
	fmt.Fprintf(out, "VPN ready; system interface %s; %d routes; applications need no proxy\n", session.name, len(p.Routes))
	for _, r := range p.Routes {
		fmt.Fprintln(out, "VPN route:", r)
	}
	ready()
	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-hostErrors:
			return &stopReconnectError{err}
		case err := <-session.errors:
			return err
		case <-runtime.ticks:
			if err := c.KeepAlive(ctx); err != nil {
				return err
			}
			fmt.Fprintln(out, "VPN session keepalive succeeded")
		}
	}
}
