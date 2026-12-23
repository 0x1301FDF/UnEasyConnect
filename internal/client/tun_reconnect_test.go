package client

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"reflect"
	"testing"
	"time"

	"uneasyconnect/internal/easyconnect"
	"uneasyconnect/internal/systemtun"
)

func TestTUNReconnectRefreshesNetworkAndCleansBeforeLogin(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	generation := 0
	var events []string
	var oldDNS netip.AddrPort
	err := superviseSessions(ctx, true, io.Discard, func(ctx context.Context, _ bool, ready func()) error {
		generation++
		if generation > 2 {
			t.Fatal("unexpected extra login")
		}
		events = append(events, "login")
		route := netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(generation), 0, 0}), 24)
		ip := netip.AddrFrom4([4]byte{10, byte(generation), 0, 2})
		dns := netip.AddrFrom4([4]byte{10, byte(generation), 0, 53})
		host := netip.AddrFrom4([4]byte{10, byte(generation), 0, 8})
		c := &reconnectClient{resources: easyconnect.Resources{Routes: []netip.Prefix{route}, DNS: []netip.Addr{dns}, Hosts: map[string][]netip.Addr{"app.internal": {host}}}}
		p, err := tunPlan(ctx, c, "auto", "auto", "internal", "", "https://192.0.2.1")
		if err != nil {
			t.Fatal(err)
		}
		ticks := make(chan time.Time, 1)
		runtime := tunRuntime{
			open: func(actual netip.Addr, _ systemtun.PacketTunnel, plan systemtun.Plan) (tunRuntimeSession, error) {
				if actual != ip || !reflect.DeepEqual(plan.DNS, []netip.Addr{dns}) || !reflect.DeepEqual(plan.Routes, []netip.Prefix{route}) {
					t.Fatal("stale network plan", actual, plan)
				}
				events = append(events, "routes+dns installed")
				return tunRuntimeSession{name: "fake", close: func() error { events = append(events, "routes+dns removed"); return nil }}, nil
			},
			hosts: func(ctx context.Context, client vpnClient, tunnel *easyconnect.Tunnel, name string, plan systemtun.Plan, manual map[string][]netip.Addr) (func() error, <-chan error, error) {
				hosts, _, err := prepareTUNHosts(plan, tunnel.IP, c.resources.Hosts, manual)
				if err != nil {
					t.Fatal(err)
				}
				if hosts["app.internal"][0] != host {
					t.Fatal("stale DNS mapping")
				}
				return startMappingDNS(ctx, hosts, nil, nil, func(address netip.AddrPort, domains []string) (func() error, error) {
					oldDNS = address
					events = append(events, "mapping installed")
					return func() error { events = append(events, "mapping removed"); return nil }, nil
				})
			}, ticks: ticks,
		}
		return runTUNRuntime(ctx, c, &easyconnect.Tunnel{IP: ip}, p, nil, io.Discard, func() {
			ready()
			if generation == 1 {
				ticks <- time.Now()
			} else {
				cancel()
			}
		}, runtime)
	}, func(context.Context, time.Duration) error {
		conn, err := net.DialTimeout("tcp", oldDNS.String(), time.Second)
		if err == nil {
			conn.Close()
			t.Fatal("old DNS listener survived into retry")
		}
		if events[len(events)-1] != "routes+dns removed" {
			t.Fatal("network not cleaned before reauth", events)
		}
		return nil
	}, time.Now)
	want := []string{"login", "routes+dns installed", "mapping installed", "mapping removed", "routes+dns removed", "login", "routes+dns installed", "mapping installed", "mapping removed", "routes+dns removed"}
	if err != nil || !reflect.DeepEqual(events, want) {
		t.Fatalf("%v %v", events, err)
	}
}

func TestTUNCleanupOnSetupFailureAndCleanupFailureStopsReconnect(t *testing.T) {
	for _, setupFailure := range []bool{true, false} {
		calls, closed := 0, 0
		failure := errors.New("DNS cleanup failed")
		err := superviseSessions(context.Background(), true, io.Discard, func(ctx context.Context, _ bool, ready func()) error {
			calls++
			ticks := make(chan time.Time, 1)
			ticks <- time.Now()
			runtime := tunRuntime{
				open: func(netip.Addr, systemtun.PacketTunnel, systemtun.Plan) (tunRuntimeSession, error) {
					return tunRuntimeSession{name: "fake", close: func() error { closed++; return failure }}, nil
				},
				hosts: func(context.Context, vpnClient, *easyconnect.Tunnel, string, systemtun.Plan, map[string][]netip.Addr) (func() error, <-chan error, error) {
					if setupFailure {
						return nil, nil, io.EOF
					}
					return func() error { return nil }, nil, nil
				}, ticks: ticks,
			}
			return runTUNRuntime(ctx, &reconnectClient{}, &easyconnect.Tunnel{}, systemtun.Plan{}, nil, io.Discard, ready, runtime)
		}, func(context.Context, time.Duration) error { t.Fatal("retried after failed cleanup"); return nil }, time.Now)
		if calls != 1 || closed != 1 || !errors.Is(err, failure) {
			t.Fatalf("calls=%d closes=%d err=%v", calls, closed, err)
		}
	}
}

type dnsOnlyClient struct{ reconnectClient }

func (*dnsOnlyClient) Resources() (easyconnect.Resources, error) {
	return easyconnect.Resources{}, errors.New("unsupported ACL")
}
func (*dnsOnlyClient) AssignedDNS() ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("10.9.0.1")}, nil
}
func TestDNSIndependentOfAutomaticRoutes(t *testing.T) {
	c := new(dnsOnlyClient)
	plan := func(routes string) (systemtun.Plan, error) {
		return tunPlan(t.Context(), c, routes, "auto", "", "", "https://192.0.2.1")
	}
	p, err := plan("10.9.0.0/16")
	if err != nil || len(p.DNS) != 1 || p.DNS[0].String() != "10.9.0.1" {
		t.Fatal(p, err)
	}
	if _, err := plan("auto"); err == nil {
		t.Fatal("automatic routes must still validate ACL")
	}
	r, err := networkResources(c, false)
	if err != nil || !reflect.DeepEqual(r.DNS, p.DNS) {
		t.Fatal("SOCKS DNS", r, err)
	}
}
