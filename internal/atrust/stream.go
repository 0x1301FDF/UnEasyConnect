package atrust

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"

	refclient "uneasyconnect/internal/atrustref/client"
	"uneasyconnect/internal/atrustref/resolve"
	"uneasyconnect/internal/diagnostic"
	"uneasyconnect/internal/easyconnect"
)

type streamCore interface {
	DomainResources() (refclient.DomainResources, error)
	HasL3TCP(net.IP, int) bool
	DialTCP(context.Context, *net.TCPAddr) (net.Conn, error)
}

func newStreamDial(core streamCore) easyconnect.StreamDialFunc {
	var tcp, l3, miss, dns sync.Once
	return func(ctx context.Context, host string, port int, lookup func() (netip.Addr, error)) (net.Conn, error) {
		var domain refclient.DomainResource
		if _, err := netip.ParseAddr(host); err != nil {
			host, err = easyconnect.NormalizeHost(host)
			if err != nil {
				return nil, err
			}
			rules, err := core.DomainResources()
			if err != nil {
				return nil, err
			}
			domain, _ = matchStreamDomain(rules, host, port)
		}
		addr := &net.TCPAddr{IP: net.IPv4zero, Port: port}
		// Only a node-resolved TCP domain can be dialed without an IPv4 address.
		if domain.AppID == "" || domain.EnableTCPPrefL3 || !domain.AddrPretend {
			ip, err := lookup()
			if err != nil {
				dns.Do(func() { diagnostic.Printf(ctx, "atrust.stream result=resolve_failed") })
				return nil, err
			}
			addr.IP = net.IP(ip.AsSlice())
		}
		if domain.AppID != "" && !domain.EnableTCPPrefL3 {
			ctx = context.WithValue(ctx, resolve.ContextKeyDomainResource, domain)
			ctx = context.WithValue(ctx, resolve.ContextKeyResolveHost, host)
		}
		if !domain.EnableTCPPrefL3 {
			conn, err := core.DialTCP(ctx, addr)
			if err == nil {
				tcp.Do(func() { diagnostic.Printf(ctx, "atrust.stream channel=tcp") })
				return conn, nil
			}
			if !errors.Is(err, refclient.ErrResourceNotFound) {
				return nil, err
			}
		}
		if (domain.AppID == "" || domain.EnableTCPPrefL3) && core.HasL3TCP(addr.IP, port) {
			l3.Do(func() { diagnostic.Printf(ctx, "atrust.stream channel=l3") })
			return nil, easyconnect.ErrStreamUnhandled
		}
		miss.Do(func() { diagnostic.Printf(ctx, "atrust.stream result=no_resource") })
		return nil, refclient.ErrResourceNotFound
	}
}

func matchStreamDomain(rules refclient.DomainResources, host string, port int) (refclient.DomainResource, bool) {
	if rule, ok := refclient.MatchDomainResource(rules[host], "tcp", port); ok {
		return rule, true
	}
	for i, c := range host {
		if c == '.' {
			if rule, ok := refclient.MatchDomainResource(rules[host[i:]], "tcp", port); ok {
				return rule, true
			}
		}
	}
	return refclient.DomainResource{}, false
}
