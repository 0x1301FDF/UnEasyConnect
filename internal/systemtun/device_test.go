package systemtun

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"testing"
)

func TestCheckGuardedRoutes(t *testing.T) {
	targets := []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("198.51.100.1")}
	if err := (&routeInstaller{}).checkTargets(); err != nil {
		t.Fatal("ordinary plans should not consult system routes")
	}
	for _, dev := range []string{"utun7", "utun70", "", "en0", "failure"} {
		calls := 0
		ops := routeOps{effective: func(ctx context.Context, ip netip.Addr) (string, error) {
			calls++
			if ip == targets[0] {
				return "utun7", nil
			}
			if dev == "failure" {
				return "", fmt.Errorf("sensitive route %s", ip)
			}
			return dev, nil
		}}
		err := (&routeInstaller{routeOps: ops, name: "utun7", plan: Plan{Guarded: targets}}).checkTargets()
		if calls != 2 || (dev == "utun7" && err != nil) || (dev != "utun7" && !errors.Is(err, ErrGuardedRoute)) {
			t.Fatal("wrong effective interface accepted or lookup error exposed")
		}
	}
}

func TestOutboundPolicy(t *testing.T) {
	ip := netip.MustParseAddr("192.0.2.10")
	routes := []netip.Prefix{netip.MustParsePrefix("198.51.100.20/32")}
	for _, tc := range []struct {
		src, dst string
		protocol byte
		allowed  bool
	}{{"192.0.2.10", "198.51.100.20", 6, true}, {"192.0.2.10", "198.51.100.20", 17, true}, {"192.0.2.10", "192.0.2.10", 17, false}, {"192.0.2.11", "198.51.100.20", 6, false}, {"192.0.2.10", "203.0.113.8", 17, false}, {"192.0.2.10", "224.0.0.251", 17, false}} {
		p := make([]byte, 20)
		p[0] = 0x45
		p[3] = 20
		p[9] = tc.protocol
		copy(p[12:16], netip.MustParseAddr(tc.src).AsSlice())
		copy(p[16:20], netip.MustParseAddr(tc.dst).AsSlice())
		if got := allowOutbound(p, ip, routes); got != tc.allowed {
			t.Fatalf("%+v got %v", tc, got)
		}
	}
}

type permissiveTunnel struct{ PacketTunnel }

func (permissiveTunnel) AllowsPacket([]byte) bool { return true }

func TestYieldedTargetsNeverReachPacketFallback(t *testing.T) {
	ip := netip.MustParseAddr("192.0.2.1")
	target := netip.MustParseAddr("198.51.100.1")
	host := netip.PrefixFrom(target, 32)
	s := Session{tunnel: permissiveTunnel{}}
	packet := make([]byte, 20)
	packet[0], packet[3], packet[9] = 0x45, 20, 6
	copy(packet[12:16], ip.AsSlice())
	copy(packet[16:20], target.AsSlice())
	if !s.allowPacket(packet, ip, Plan{}) {
		t.Fatal("dynamic packet lost")
	}
	for _, plan := range []Plan{{Bypass: []netip.Prefix{host}}, {Exclude: []netip.Addr{target}}} {
		if s.allowPacket(packet, ip, plan) {
			t.Fatal("reintroduced excluded address via policy")
		}
	}
	s.skipped = map[netip.Addr]string{target: "utun5"}
	if s.allowPacket(packet, ip, Plan{Routes: []netip.Prefix{host}}) || s.allowPacket(packet, ip, Plan{}) {
		t.Fatal("skipped host accepted")
	}
}
