package client

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"
	"uneasyconnect/internal/systemtun"
)

func TestTUNHostsRoutingAndOverrides(t *testing.T) {
	p := systemtun.Plan{Routes: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}, Exclude: []netip.Addr{netip.MustParseAddr("10.0.0.1")}, Bypass: []netip.Prefix{netip.MustParsePrefix("10.0.0.128/25")}}
	self := netip.MustParseAddr("10.0.0.2")
	server := map[string][]netip.Addr{"app.internal": {netip.MustParseAddr("10.0.0.1")}}
	manual := map[string][]netip.Addr{"APP.Internal.": {netip.MustParseAddr("10.0.0.8")}}
	hosts, domains, err := prepareTUNHosts(p, self, server, manual)
	if err != nil || len(domains) != 1 || domains[0] != "app.internal" || hosts["app.internal"][0].String() != "10.0.0.8" {
		t.Fatalf("%v %v %v", hosts, domains, err)
	}
	for _, ip := range []string{"10.0.0.1", "10.0.0.2", "10.0.0.128", "10.1.0.1", "127.0.0.1"} {
		if _, _, err := prepareTUNHosts(p, self, map[string][]netip.Addr{"app.internal": {netip.MustParseAddr(ip)}}); err == nil {
			t.Fatalf("accepted excluded/self/unrouted address %s", ip)
		}
	}
}

func TestMappingDNSInstallFailureClosesListener(t *testing.T) {
	var address netip.AddrPort
	fail := errors.New("install failed")
	_, _, err := startMappingDNS(context.Background(), map[string][]netip.Addr{"app.internal": {netip.MustParseAddr("10.0.0.8")}}, nil, nil, func(a netip.AddrPort, domains []string) (func() error, error) { address = a; return nil, fail })
	if !errors.Is(err, fail) {
		t.Fatal(err)
	}
	conn, err := net.DialTimeout("tcp", address.String(), time.Second)
	if err == nil {
		conn.Close()
		t.Fatal("listener survived failed DNS installation")
	}
}

func TestMappingDNSCleanupRemovesResolverAndListener(t *testing.T) {
	removed := false
	var address netip.AddrPort
	cleanup, _, err := startMappingDNS(context.Background(), map[string][]netip.Addr{"app.internal": {netip.MustParseAddr("10.0.0.8")}}, nil, nil, func(a netip.AddrPort, domains []string) (func() error, error) {
		address = a
		if len(domains) != 1 || domains[0] != "app.internal" {
			t.Fatal(domains)
		}
		return func() error { removed = true; return nil }, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = cleanup(); err != nil || !removed {
		t.Fatalf("cleanup: %v, removed=%v", err, removed)
	}
	conn, err := net.DialTimeout("tcp", address.String(), time.Second)
	if err == nil {
		conn.Close()
		t.Fatal("listener survived cleanup")
	}
}
