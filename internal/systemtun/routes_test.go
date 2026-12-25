package systemtun

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
)

func TestRouteCollisionSplitAndPin(t *testing.T) {
	const name = "utun8"
	prefix := netip.MustParsePrefix
	parent := prefix("192.0.2.0/30")
	guard := netip.MustParseAddr("192.0.2.3")
	dns := netip.MustParseAddr("192.0.2.1")
	var log RouteEvents
	plan, err := Normalize(Plan{Routes: []netip.Prefix{parent}, Guarded: []netip.Addr{guard}, DNS: []netip.Addr{dns}, Report: log.Record})
	if err != nil {
		t.Fatal(err)
	}
	var adds []netip.Prefix
	ops := routeOps{
		add: func(dev string, r netip.Prefix) error {
			if dev != name || r.Bits() < parent.Bits() || !parent.Contains(r.Addr()) {
				t.Fatalf("expanded route %s", r)
			}
			adds = append(adds, r)
			if r == parent {
				return os.ErrExist
			}
			return nil
		},
		lookup: func(_ context.Context, ip netip.Addr) (routeInfo, error) {
			return routeInfo{"utun3", parent, true}, nil
		},
		effective: func(_ context.Context, ip netip.Addr) (string, error) {
			if ip == dns && !slices.Contains(adds, netip.PrefixFrom(dns, 32)) {
				return "utun3", nil
			}
			return name, nil
		},
	}
	skipped, err := ops.apply(name, netip.MustParseAddr("203.0.113.1"), plan)
	want := []netip.Prefix{parent, prefix("192.0.2.0/31"), prefix("192.0.2.2/31"), prefix("192.0.2.3/32"), prefix("192.0.2.1/32")}
	if err != nil || len(skipped) != 0 || !slices.Equal(adds, want) {
		t.Fatalf("add=%v err=%v", adds, err)
	}
	if len(log.Events) != 4 || log.Events[0].Action != "split" || log.Events[0].Interface != "utun3" || log.Events[1].Action != "pin" || !log.Events[1].DNS || !log.Events[3].Guarded {
		t.Fatal(log)
	}
}

func TestRouteCollisionRequiresExactOwnership(t *testing.T) {
	self := netip.MustParseAddr("203.0.113.1")
	target := netip.MustParseAddr("198.51.100.1")
	host := netip.PrefixFrom(target, 32)
	other := netip.MustParsePrefix("192.0.2.0/24")
	for _, tc := range []struct {
		mode   string
		reason string
	}{
		{"reuse", ""}, {"skip", ""}, {"moved", "interface_mismatch"}, {"guard", "interface_mismatch"},
		{"dns", "interface_mismatch"}, {"mapping", "interface_mismatch"}, {"manual", "interface_mismatch"},
		{"physical", "already_exists"}, {"unknown", "unreadable"}, {"only", "unavailable"},
		{"wider", "interface_mismatch"}, {"own_wider", "interface_mismatch"}, {"timeout", "timeout"}, {"permission", "access_denied"},
		{"malformed", "lookup_failed"}, {"not_duplicate", "other"}, {"guard_elsewhere", ""},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			var log RouteEvents
			p := Plan{Routes: []netip.Prefix{host, other}, Report: log.Record}
			var mappings map[string][]netip.Addr
			switch tc.mode {
			case "guard":
				p.Guarded = []netip.Addr{target}
			case "dns":
				p.DNS = []netip.Addr{target}
			case "mapping":
				mappings = map[string][]netip.Addr{"service.invalid": {target}}
			case "manual":
				p.Manual = true
			case "guard_elsewhere":
				p.Guarded = []netip.Addr{other.Addr()}
			case "only":
				p.Routes = p.Routes[:1]
			}
			p.MarkOptional(self, mappings)
			lookup := 0
			ops := routeOps{
				add: func(name string, r netip.Prefix) error {
					if r != host {
						return nil
					}
					switch tc.mode {
					case "timeout":
						return context.DeadlineExceeded
					case "permission":
						return os.ErrPermission
					case "not_duplicate":
						return errors.New("password=private File exists")
					}
					return os.ErrExist
				},
				lookup: func(_ context.Context, ip netip.Addr) (routeInfo, error) {
					lookup++
					info := routeInfo{"utun5", host, true}
					switch tc.mode {
					case "reuse":
						info.iface = "utun7"
					case "moved":
						if lookup > 1 {
							info.iface = "utun6"
						}
					case "physical":
						info.iface = "en0"
						info.tunnel = false
					case "unknown":
						info.prefix = netip.Prefix{}
					case "malformed":
						return routeInfo{}, errors.New("private")
					case "wider", "own_wider":
						if tc.mode == "own_wider" {
							info.iface = "utun7"
						}
						info.prefix = netip.MustParsePrefix("198.51.100.0/24")
					}
					return info, nil
				},
				effective: func(context.Context, netip.Addr) (string, error) { return "utun7", nil },
			}
			skipped, err := ops.apply("utun7", self, p)
			if tc.reason == "" {
				if err != nil || len(log.Events) == 0 {
					t.Fatal(err)
				}
				if tc.mode == "reuse" {
					if len(skipped) != 0 || log.Events[0].Action != "reuse" || lookup != 1 {
						t.Fatal(log)
					}
				} else if skipped[target] != "utun5" || lookup != 2 || !log.Skipped[target] {
					t.Fatal(log)
				}
				return
			}
			var failure *SetupError
			if !errors.As(err, &failure) || failure.Reason != tc.reason || failure.Prefix != host || !strings.Contains(err.Error(), target.String()) ||
				strings.Contains(err.Error(), "/32") || strings.Contains(err.Error(), "utun") || strings.Contains(err.Error(), "en0") ||
				strings.Contains(err.Error()+SetupDiagnostic(err), "private") {
				t.Fatal(err)
			}
			if errors.Is(err, ErrGuardedRoute) != (tc.mode == "guard") {
				t.Fatal("wrong guard attribution")
			}
			if tc.mode == "guard" && (err.Error() != "198.51.100.1 正由其他 VPN 或网络工具使用，当前 VPN 无法正常访问该地址。请断开其他 VPN 或退出相关网络工具后重试。" ||
				!strings.Contains(SetupDiagnostic(err), "prefix=198.51.100.1/32 source=tunnel interface=utun5 vpn_interface=utun7")) {
				t.Fatal(err)
			}
			if tc.mode == "physical" && (!strings.Contains(err.Error(), "与当前系统的网络设置冲突") || !strings.Contains(SetupDiagnostic(err), "source=system interface=en0")) {
				t.Fatal(err)
			}
			if tc.mode == "wider" && !strings.Contains(SetupDiagnostic(err), "matched_prefix=198.51.100.0/24") {
				t.Fatal(err)
			}
			if tc.mode == "own_wider" && (failure.Source != "system" || strings.Contains(err.Error(), "其他 VPN")) {
				t.Fatal("own route attributed to another VPN", err)
			}
			if (tc.mode == "not_duplicate" || tc.mode == "permission" || tc.mode == "timeout") && lookup != 0 {
				t.Fatal("retried non-collision")
			}
		})
	}
}

func TestRouteCollisionLimits(t *testing.T) {
	p := Plan{Routes: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}
	var requested netip.Prefix
	calls := 0
	ops := routeOps{
		add: func(_ string, r netip.Prefix) error {
			calls++
			requested = r
			if r.Bits() < 25 {
				return os.ErrExist
			}
			return nil
		},
		lookup: func(context.Context, netip.Addr) (routeInfo, error) { return routeInfo{"utun5", requested, true}, nil },
	}
	if _, err := ops.apply("utun7", netip.MustParseAddr("192.0.2.1"), p); !strings.Contains(SetupDiagnostic(err), "reason=limit") || calls > 2*maxRouteSplits+1 {
		t.Fatalf("%d operations: %v", calls, err)
	}
}

func TestRouteDiagnosticBoundaries(t *testing.T) {
	r := netip.MustParsePrefix("192.0.2.0/24")
	e := RouteEvent{Prefix: r, Interface: "utun9", Action: "split", Reason: "already_exists", Source: "tunnel"}
	for _, field := range []string{"prefix=192.0.2.0/24", "action=split", "interface=utun9", "source=tunnel"} {
		if !strings.Contains(e.Diagnostic(), field) {
			t.Fatal(e.Diagnostic())
		}
	}
	for _, p := range []string{"private", "utun2\n[DEBUG]", "en0 token=private"} {
		e.Interface = p
		if e.Diagnostic() != "" {
			t.Fatal("untrusted interface")
		}
		failure := &SetupError{Stage: "route_verify", Reason: "interface_mismatch", Prefix: r, Source: p, Interface: p, VPNInterface: p}
		if strings.Contains(SetupDiagnostic(failure), p) {
			t.Fatal("raw source")
		}
	}
}

func TestMappedAddressMayBePinnedButNeverSkipped(t *testing.T) {
	target := netip.MustParseAddr("192.0.2.10")
	self := netip.MustParseAddr("203.0.113.1")
	network := netip.MustParsePrefix("192.0.2.0/24")
	host := netip.PrefixFrom(target, 32)
	p := Plan{Routes: []netip.Prefix{network}}
	p.MarkOptional(self, map[string][]netip.Addr{"example.invalid": {target, target}})
	wire, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	var actual Plan
	if json.Unmarshal(wire, &actual) != nil || !slices.Equal(actual.Required, []netip.Addr{target}) {
		t.Fatal("lost mapped address")
	}
	for _, blocked := range []bool{false, true} {
		pinned := false
		ops := routeOps{
			add: func(_ string, r netip.Prefix) error {
				if r == network {
					return nil
				}
				if r != host {
					t.Fatal("mapping widened")
				}
				if blocked {
					return os.ErrExist
				}
				pinned = true
				return nil
			},
			lookup: func(context.Context, netip.Addr) (routeInfo, error) { return routeInfo{"utun4", host, true}, nil },
			effective: func(context.Context, netip.Addr) (string, error) {
				if pinned {
					return "utun8", nil
				}
				return "utun4", nil
			},
		}
		skipped, err := ops.apply("utun8", self, actual)
		if (err != nil) != blocked || len(skipped) > 0 || pinned == blocked || blocked && !strings.Contains(err.Error(), "域名映射地址 "+target.String()) {
			t.Fatal(err)
		}
	}
	actual.Required = []netip.Addr{netip.MustParseAddr("198.51.100.1")}
	if _, err := Normalize(actual); err == nil {
		t.Fatal("mapped IP outside plan accepted")
	}
}
