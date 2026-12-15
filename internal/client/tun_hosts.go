package client

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"sort"

	"uneasyconnect/internal/easyconnect"
	"uneasyconnect/internal/mappingdns"
	"uneasyconnect/internal/systemtun"
)

func prepareTUNHosts(p systemtun.Plan, self netip.Addr, sources ...map[string][]netip.Addr) (map[string][]netip.Addr, []string, error) {
	hosts := make(map[string][]netip.Addr)
	for _, source := range sources {
		for name, ips := range source {
			host, err := easyconnect.NormalizeHost(name)
			if err != nil {
				return nil, nil, err
			}
			hosts[host] = append([]netip.Addr(nil), ips...)
		}
	}
	domains := make([]string, 0, len(hosts))
	for host, ips := range hosts {
		for _, ip := range ips {
			allowed := false
			for _, route := range p.Routes {
				allowed = allowed || route.Contains(ip)
			}
			if !easyconnect.ValidHostIP(ip) || ip == self {
				allowed = false
			}
			for _, excluded := range p.Exclude {
				if ip == excluded {
					allowed = false
				}
			}
			for _, bypass := range p.Bypass {
				if bypass.Contains(ip) {
					allowed = false
				}
			}
			if !allowed {
				return nil, nil, fmt.Errorf("TUN host mapping %s targets an excluded or unrouted address; include its authorized IPv4 in network.tun_routes", host)
			}
		}
		domains = append(domains, host)
	}
	sort.Strings(domains)
	return hosts, domains, nil
}

func startTUNHosts(ctx context.Context, _ vpnClient, t *easyconnect.Tunnel, name string, p systemtun.Plan, hosts map[string][]netip.Addr) (func() error, <-chan error, error) {
	noop := func() error { return nil }
	if runtime.GOOS != "darwin" {
		return noop, nil, nil
	}
	if len(hosts) == 0 {
		return noop, nil, nil
	}
	// Upstream forwarding must also stay within the VPN route plan.
	var upstream []netip.Addr
	for _, ip := range p.DNS {
		for _, route := range p.Routes {
			if route.Contains(ip) {
				upstream = append(upstream, ip)
				break
			}
		}
	}
	return startMappingDNS(ctx, hosts, upstream, t.Policy, func(address netip.AddrPort, domains []string) (func() error, error) {
		return systemtun.ConfigureMappingDNS(name, address, domains)
	})
}

func startMappingDNS(ctx context.Context, hosts map[string][]netip.Addr, upstream []netip.Addr, policy *easyconnect.ResourcePolicy, install func(netip.AddrPort, []string) (func() error, error)) (func() error, <-chan error, error) {
	domains := make([]string, 0, len(hosts))
	for host := range hosts {
		domains = append(domains, host)
	}
	sort.Strings(domains)
	server, err := mappingdns.Start(ctx, hosts, upstream, policy)
	if err != nil {
		return nil, nil, err
	}
	closeDNS, err := install(server.Address(), domains)
	if err != nil {
		server.Close()
		return nil, nil, err
	}
	return func() error { return errors.Join(closeDNS(), server.Close()) }, server.Errors(), nil
}
