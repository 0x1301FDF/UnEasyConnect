package client

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"uneasyconnect/internal/diagnostic"
	"uneasyconnect/internal/easyconnect"
	"uneasyconnect/internal/systemtun"
)

type testRouteLink struct {
	systemtun.Link
	closed bool
}

func (l *testRouteLink) InterfaceName() string { return "utun3" }
func (l *testRouteLink) Errors() <-chan error  { return nil }
func (l *testRouteLink) Close() error          { l.closed = true; return nil }

func TestTUNCoexistenceNotice(t *testing.T) {
	ip, prefix := netip.MustParseAddr, netip.MustParsePrefix
	var info TunnelInfo
	m := &Manager{OnTunnel: func(_ string, i TunnelInfo) { info = i }}
	old, current := testSession(t, m, "first.yaml"), testSession(t, m, "second.yaml")
	old.name = "已重命名"
	if err := old.reserve(ip("203.0.113.10"), systemtun.Plan{Routes: []netip.Prefix{prefix("192.0.2.0/25")}}); err != nil {
		t.Fatal(err)
	}
	old.tunReady = true
	target := ip("198.51.100.7")
	plan := systemtun.Plan{Routes: []netip.Prefix{prefix("192.0.2.0/24"), prefix("198.51.100.7/32"), prefix("198.51.100.8/32")}}
	link := &testRouteLink{}
	current.openTUN = func(_ netip.Addr, _ systemtun.PacketTunnel, p systemtun.Plan) (systemtun.Link, error) {
		if p.Contains(ip("192.0.2.1")) || !p.Contains(ip("192.0.2.129")) || !slices.Contains(p.Optional, target) || !contains(p.PeerBypass, ip("192.0.2.1")) {
			t.Fatal("backend did not receive the adjusted plan")
		}
		p.Report(systemtun.RouteEvent{Prefix: prefix("192.0.2.128/25"), Action: "split", Reason: "already_exists", Source: "tunnel", Interface: "utun4"})
		p.Report(systemtun.RouteEvent{Prefix: prefix("198.51.100.7/32"), Action: "skip", Reason: "other_tunnel", Source: "tunnel", Interface: "utun5"})
		p.Report(systemtun.RouteEvent{Prefix: prefix("198.51.100.8/32"), Action: "reuse", Reason: "owned", Interface: "utun3"})
		p.Report(systemtun.RouteEvent{Prefix: prefix("198.51.100.8/32"), Action: "private.example", Reason: "owned"})
		return link, nil
	}
	var debug, output strings.Builder
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ctx = diagnostic.Start(diagnostic.WithSink(ctx, func(line string) { debug.WriteString(line + "\n") }), "easyconnect")
	var notices []string
	ctx = WithRouteNotice(ctx, func(message string) { notices = append(notices, message) })
	tunnel := &easyconnect.Tunnel{IP: ip("203.0.113.20"), Policy: &easyconnect.ResourcePolicy{}}
	if err := runTUN(ctx, &reconnectClient{}, tunnel, plan, nil, &output, cancel, current); err != nil {
		t.Fatal(err)
	}
	if !link.closed || info.Interface != "utun3" || current.plan.Report != nil || !slices.Equal(info.Routes, []netip.Prefix{prefix("192.0.2.128/25"), prefix("198.51.100.8/32")}) {
		t.Fatal("incorrect effective routes or missing teardown", info)
	}
	if len(notices) != 1 || !strings.Contains(output.String(), notices[0]) || strings.Contains(output.String(), "VPN route: 198.51.100.7") {
		t.Fatal("missing or misleading co-existence notice", output.String(), notices)
	}
	for _, field := range []string{"与 UnEasyConnect 配置「已重命名」冲突", "192.0.2.0/25", "跳过 1 个", "198.51.100.7 utun5", "其他隧道", "192.0.2.128/25 utun4", "198.51.100.8 utun3"} {
		if !strings.Contains(notices[0], field) {
			t.Fatal("missing route detail", field)
		}
	}
	for _, field := range []string{"reason=session_conflict", "source=session", "action=skip prefix=198.51.100.7/32", "interface=utun5", "tun.open result=ok"} {
		if !strings.Contains(debug.String(), field) {
			t.Fatal("missing diagnostic", field)
		}
	}
	if strings.Contains(debug.String(), old.name) || strings.Contains(debug.String(), "private.example") {
		t.Fatal("configuration name or untrusted metadata in DEBUG")
	}
}

func TestTUNPeerConflictBoundaries(t *testing.T) {
	ip, prefix := netip.MustParseAddr, netip.MustParsePrefix
	m := &Manager{}
	existing, next := testSession(t, m, "peer.yaml"), testSession(t, m, "new.yaml")
	if err := existing.reserve(ip("203.0.113.1"), systemtun.Plan{Routes: []netip.Prefix{prefix("192.0.2.0/25")}, Mappings: []string{"private.example"}}); err != nil {
		t.Fatal(err)
	}
	if err := existing.protect(ip("198.51.100.77")); err != nil {
		t.Fatal(err)
	}
	next.openTUN = func(netip.Addr, systemtun.PacketTunnel, systemtun.Plan) (systemtun.Link, error) {
		t.Fatal("started TUN with unsafe conflict")
		return nil, nil
	}
	for _, kind := range []string{"manual", "pending-peer", "guarded", "mapped", "endpoint", "duplicate-domain"} {
		t.Run(kind, func(t *testing.T) {
			existing.tunReady = kind != "pending-peer"
			tunnel := &easyconnect.Tunnel{IP: ip("203.0.113.20"), Policy: &easyconnect.ResourcePolicy{}}
			p := systemtun.Plan{Routes: []netip.Prefix{prefix("192.0.2.0/24")}}
			var hosts map[string][]netip.Addr
			want := "192.0.2.0/25"
			switch kind {
			case "manual":
				p.Manual = true
			case "guarded":
				p.Guarded = []netip.Addr{ip("192.0.2.8")}
			case "mapped":
				hosts = map[string][]netip.Addr{"static.example": {ip("192.0.2.8")}}
			case "endpoint":
				p.Routes = append(p.Routes, prefix("198.51.100.77/32"))
				want = "198.51.100.77"
			case "duplicate-domain":
				hosts = map[string][]netip.Addr{"private.example": {ip("192.0.2.150")}}
				want = "private.example"
			}
			var debug, output strings.Builder
			ctx := diagnostic.Start(diagnostic.WithSink(t.Context(), func(line string) { debug.WriteString(line) }), "easyconnect")
			err := runTUN(ctx, &reconnectClient{}, tunnel, p, hosts, &output, func() { t.Fatal("unexpected readiness") }, next)
			message := SessionConflictMessage(fmt.Errorf("raw request: %w", err))
			if err == nil || retrySession(err) || !strings.Contains(message, "与 UnEasyConnect 配置「peer」冲突") || !strings.Contains(message, want) || strings.Contains(message, existing.label) {
				t.Fatalf("unexpected local failure %v", err)
			}
			if strings.Contains(debug.String(), "private.example") || strings.Contains(debug.String(), "peer") || (kind != "duplicate-domain" && !strings.Contains(debug.String(), want)) {
				t.Fatalf("unexpected conflict diagnostic %q", debug.String())
			}
		})
	}
}

func TestTUNDynamicConflicts(t *testing.T) {
	ip := netip.MustParseAddr
	conflict := netip.MustParsePrefix("192.0.2.0/25")
	p := systemtun.Plan{Bypass: []netip.Prefix{conflict}, PeerBypass: []netip.Prefix{conflict}}
	notices := make(chan string, 4)
	var attempts int
	runtime := tunRuntime{
		notices: notices, peers: []peerBypass{{"姓名", p.PeerBypass}}, skipped: map[netip.Addr]bool{ip("192.0.2.180"): true},
		addRoute: func(_ string, target netip.Addr) error {
			attempts++
			return &systemtun.SetupError{Stage: "route_verify", Prefix: netip.PrefixFrom(target, 32), Source: "tunnel", Interface: "utun5", Reason: "interface_mismatch", Err: errors.New("private.example")}
		},
	}
	var debug strings.Builder
	ctx := diagnostic.Start(diagnostic.WithSink(t.Context(), func(line string) { debug.WriteString(line) }), "easyconnect")
	learn := runtime.domainRouteHandler(ctx, "test", p)
	if SessionConflictMessage(learn(ip("192.0.2.20"))) == "" || learn(ip("192.0.2.180")) == nil || attempts != 0 || len(notices) != 0 {
		t.Fatal("surrendered route accepted or reinstalled")
	}
	for range 3 {
		if learn(ip("198.51.100.1")) == nil {
			t.Fatal("granted route after backend failure")
		}
	}
	if len(notices) != 1 {
		t.Fatal("expected one rate-limited notice")
	}
	message := <-notices
	if !strings.Contains(message, "其他隧道") || !strings.Contains(message, "utun5") || !strings.Contains(message, "198.51.100.1") || !strings.Contains(debug.String(), "reason=interface_mismatch prefix=198.51.100.1/32") || strings.Contains(message+debug.String(), "private.example") || strings.Contains(debug.String(), "姓名") {
		t.Fatal("missing dynamic route metadata or unsafe dynamic error")
	}
}

func TestTUNOpenFailureDiagnostics(t *testing.T) {
	ip := netip.MustParseAddr("192.0.2.8")
	host := netip.PrefixFrom(ip, 32)
	for _, kind := range []string{"backend", "invalid-skip"} {
		t.Run(kind, func(t *testing.T) {
			var debug, output strings.Builder
			ctx := diagnostic.Start(diagnostic.WithSink(t.Context(), func(line string) { debug.WriteString(line) }), "easyconnect")
			ctx = WithRouteNotice(ctx, func(string) { t.Fatal("failure announced success") })
			p := systemtun.Plan{Routes: []netip.Prefix{host, netip.MustParsePrefix("198.51.100.0/24")}, Guarded: []netip.Addr{ip}}
			closed := false
			runtime := tunRuntime{open: func(_ netip.Addr, _ systemtun.PacketTunnel, plan systemtun.Plan) (tunRuntimeSession, error) {
				if kind == "backend" {
					plan.Report(systemtun.RouteEvent{Prefix: host, Action: "failed", Reason: "interface_mismatch", Guarded: true, Interface: "utun4", Source: "tunnel"})
					return tunRuntimeSession{}, &systemtun.SetupError{Prefix: host, Stage: "route_verify", Reason: "interface_mismatch", Guarded: true, Err: errors.New("private.example")}
				}
				plan.Report(systemtun.RouteEvent{Prefix: host, Action: "skip", Reason: "other_tunnel"})
				return tunRuntimeSession{close: func() error { closed = true; return nil }}, nil
			}}
			err := runTUNRuntime(ctx, &reconnectClient{}, &easyconnect.Tunnel{}, p, nil, &output, func() { t.Fatal("unexpected readiness") }, runtime)
			if err == nil || retrySession(err) || closed != (kind == "invalid-skip") || output.Len() != 0 || strings.Contains(debug.String(), "private.example") {
				t.Fatal("unsafe setup failure or missing cleanup")
			}
			if kind == "backend" && (!strings.Contains(debug.String(), "action=failed prefix=192.0.2.8/32") || !strings.Contains(debug.String(), "stage=route_verify reason=interface_mismatch")) {
				t.Fatal("missing backend failure details")
			}
		})
	}
}

func TestSessionConflictNames(t *testing.T) {
	m := &Manager{}
	a, b := testSession(t, m, "same.yaml"), testSession(t, m, "same.yaml")
	if a.displayName() == b.displayName() {
		t.Fatal("same-named CLI configurations should be distinguishable")
	}
	if err := a.protect(netip.MustParseAddr("192.0.2.8")); err != nil {
		t.Fatal(err)
	}
	err := b.reserve(netip.MustParseAddr("192.0.2.8"), systemtun.Plan{})
	if message := SessionConflictMessage(err); !strings.Contains(message, a.displayName()) || strings.Contains(message, a.label) {
		t.Fatal("wrong CLI label in conflict message")
	}
	a.release()
	ctx := WithProfileName(t.Context(), "显示名")
	name, _ := ctx.Value(profileNameKey{}).(string)
	named, err := m.acquireNamed(a.label, name)
	if err != nil {
		t.Fatal(err)
	}
	defer named.release()
	if err := named.reserveListener("127.0.0.1:1080"); err != nil {
		t.Fatal(err)
	}
	if message := SessionConflictMessage(b.reserveListener("127.0.0.1:1080")); !strings.Contains(message, "配置「显示名」") || !strings.Contains(message, "127.0.0.1:1080") {
		t.Fatal("missing desktop display name or conflicting listener")
	}
}

type testPoolTransport struct{ *reconnectPackets }

func (*testPoolTransport) MappingNames() []string { return []string{"private.example"} }

func TestTUNPlainAutomaticAndVirtualPool(t *testing.T) {
	for _, pool := range []bool{false, true} {
		ip, prefix := netip.MustParseAddr, netip.MustParsePrefix
		m := &Manager{}
		a, b := testSession(t, m, "first.yaml"), testSession(t, m, "second.yaml")
		if err := a.reserve(ip("203.0.113.1"), systemtun.Plan{Routes: []netip.Prefix{prefix("192.0.2.128/25")}}); err != nil {
			t.Fatal(err)
		}
		a.tunReady = true
		plan := systemtun.Plan{Routes: []netip.Prefix{prefix("192.0.2.0/24")}}
		open := false
		b.openTUN = func(_ netip.Addr, _ systemtun.PacketTunnel, p systemtun.Plan) (systemtun.Link, error) {
			open = true
			if pool || !slices.Equal(p.Routes, []netip.Prefix{prefix("192.0.2.0/25")}) {
				t.Fatal("incorrect effective routes")
			}
			return &testRouteLink{}, nil
		}
		tunnel := &easyconnect.Tunnel{IP: ip("203.0.113.2")}
		if pool {
			tunnel.PacketConn = &testPoolTransport{}
		}
		ctx, cancel := context.WithCancel(t.Context())
		var out strings.Builder
		err := runTUN(ctx, &reconnectClient{}, tunnel, plan, nil, &out, cancel, b)
		cancel()
		if open == pool || (err != nil) != pool || b.tunReady {
			t.Fatal("unexpected state for virtual pool", pool, err)
		}
	}
}
