package atrust

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"testing"

	refclient "uneasyconnect/internal/atrustref/client"
	"uneasyconnect/internal/atrustref/resolve"
	"uneasyconnect/internal/easyconnect"
	"uneasyconnect/internal/vpn"
)

type fakeStream struct {
	domains refclient.DomainResources
	l3      net.IP
	dial    func(context.Context, *net.TCPAddr) (net.Conn, error)
}

func (f fakeStream) DomainResources() (refclient.DomainResources, error) { return f.domains, nil }
func (f fakeStream) HasL3TCP(ip net.IP, port int) bool                   { return port == 80 && f.l3.Equal(ip) }
func (f fakeStream) DialTCP(ctx context.Context, addr *net.TCPAddr) (net.Conn, error) {
	return f.dial(ctx, addr)
}

func TestStreamDomainSelection(t *testing.T) {
	ip := netip.MustParseAddr("10.1.1.1")
	core := fakeStream{domains: refclient.DomainResources{
		"git.example": {{AppID: "exact", Protocol: "tcp", PortMin: 80, PortMax: 80, AddrPretend: true}},
		".example":    {{AppID: "wild", Protocol: "all", PortMin: 1, PortMax: 65535}},
		"l3.example":  {{AppID: "l3", Protocol: "tcp", PortMin: 80, PortMax: 443, EnableTCPPrefL3: true, AddrPretend: true}},
	}, l3: net.IP(ip.AsSlice())}
	for _, tc := range []struct {
		host             string
		port             int
		app, domain, dst string
		want             error
	}{
		{"Git.Example.", 80, "exact", "git.example", "0.0.0.0", nil},
		{"git.example", 443, "wild", "git.example", ip.String(), nil},
		{"a.b.example", 80, "wild", "a.b.example", ip.String(), nil},
		{"otherexample", 80, "", "", ip.String(), nil},
		{"l3.example", 80, "", "", "", easyconnect.ErrStreamUnhandled},
		{"l3.example", 443, "", "", "", refclient.ErrResourceNotFound},
	} {
		t.Run(net.JoinHostPort(tc.host, fmt.Sprint(tc.port)), func(t *testing.T) {
			called := false
			core.dial = func(ctx context.Context, addr *net.TCPAddr) (net.Conn, error) {
				called = true
				rule, _ := ctx.Value(resolve.ContextKeyDomainResource).(refclient.DomainResource)
				name, _ := ctx.Value(resolve.ContextKeyResolveHost).(string)
				if name != tc.domain || rule.AppID != tc.app || resolve.IgnoreTCPPrefL3(ctx) || addr.IP.String() != tc.dst || addr.Port != tc.port {
					t.Fatalf("unexpected dial %s %s %v", name, rule.AppID, addr)
				}
				left, right := net.Pipe()
				right.Close()
				return left, nil
			}
			conn, err := newStreamDial(core)(t.Context(), tc.host, tc.port, func() (netip.Addr, error) {
				if tc.app == "exact" {
					t.Fatal("node-resolved domain requested DNS")
				}
				return ip, nil
			})
			if conn != nil {
				conn.Close()
			}
			if !errors.Is(err, tc.want) || called != (tc.dst != "") {
				t.Fatalf("dial=%v error=%v", called, err)
			}
		})
	}
}

func TestStreamUsesMappedIPAndRejectsOnlyOneConnection(t *testing.T) {
	local, remote := net.Pipe()
	defer remote.Close()
	ip := netip.MustParseAddr("10.2.2.2")
	core := fakeStream{dial: func(_ context.Context, addr *net.TCPAddr) (net.Conn, error) {
		if !addr.IP.Equal(net.IP(ip.AsSlice())) {
			t.Fatalf("unexpected IP %v", addr)
		}
		if addr.Port != 80 {
			return nil, refclient.ErrResourceNotFound
		}
		left, right := net.Pipe()
		right.Close()
		return left, nil
	}}
	tunnel := &easyconnect.Tunnel{IP: netip.MustParseAddr("172.20.0.5"), PacketConn: local, StreamDial: newStreamDial(core)}
	n, err := vpn.New(tunnel, nil, map[string][]netip.Addr{"git.example": {netip.MustParseAddr("10.1.1.1")}}, map[string][]netip.Addr{"git.example": {ip}})
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	if _, err := n.DialContext(t.Context(), "tcp", "git.example:443"); !errors.Is(err, refclient.ErrResourceNotFound) {
		t.Fatal(err)
	}
	for _, addr := range []string{"git.example:80", "10.2.2.2:80"} {
		conn, err := n.DialContext(t.Context(), "tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		conn.Close()
	}
}

func TestStreamNoFallbackOnDNSOrTransportError(t *testing.T) {
	failure := errors.New("failed")
	core := fakeStream{l3: net.ParseIP("10.1.1.1"), dial: func(context.Context, *net.TCPAddr) (net.Conn, error) { return nil, failure }}
	dial := newStreamDial(core)
	for _, lookupErr := range []error{nil, context.DeadlineExceeded} {
		_, err := dial(t.Context(), "git.example", 80, func() (netip.Addr, error) { return netip.MustParseAddr("10.1.1.1"), lookupErr })
		if lookupErr != nil && err != lookupErr || lookupErr == nil && err != failure {
			t.Fatal(err)
		}
	}
}

func TestStreamIPRequiresL3GrantAfterTCPMiss(t *testing.T) {
	ip := netip.MustParseAddr("10.1.1.1")
	core := fakeStream{l3: net.IP(ip.AsSlice()), dial: func(context.Context, *net.TCPAddr) (net.Conn, error) {
		return nil, fmt.Errorf("tcp: %w", refclient.ErrResourceNotFound)
	}}
	dial := newStreamDial(core)
	for _, host := range []string{"git.example", ip.String()} {
		for port, want := range map[int]error{80: easyconnect.ErrStreamUnhandled, 443: refclient.ErrResourceNotFound} {
			_, err := dial(t.Context(), host, port, func() (netip.Addr, error) { return ip, nil })
			if !errors.Is(err, want) {
				t.Fatalf("%s:%d got %v, want %v", host, port, err, want)
			}
		}
	}
}
