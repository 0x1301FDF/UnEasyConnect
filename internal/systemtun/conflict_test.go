package systemtun

import (
	"net/netip"
	"strings"
	"testing"
)

func TestNamedConflictMessages(t *testing.T) {
	ip, prefix := netip.MustParseAddr, netip.MustParsePrefix
	self, other := ip("10.8.0.2"), ip("10.9.0.2")
	office := Plan{Routes: []netip.Prefix{prefix("10.20.0.0/16")}, DNS: []netip.Addr{ip("10.20.0.1")}, Mappings: []string{"example.com"}}
	for _, tc := range []struct {
		self netip.Addr
		plan Plan
		want string
	}{
		{other, Plan{}, "和「总部办公」分配到了相同的 IP 地址 10.9.0.2"},
		{self, Plan{DNS: []netip.Addr{ip("10.8.0.1")}}, "和「总部办公」都需要修改系统默认 DNS"},
		{self, Plan{Domains: []string{"example.com"}}, "和「总部办公」都需要解析 example.com"},
		{self, Plan{Routes: []netip.Prefix{prefix("10.20.42.0/24")}}, "网段 10.20.42.0/24 与「总部办公」的 10.20.0.0/16 重叠"},
		{self, Plan{Routes: []netip.Prefix{prefix("10.20.42.1/32")}}, "地址 10.20.42.1 与「总部办公」的 10.20.0.0/16 重叠"},
		{self, Plan{Routes: []netip.Prefix{prefix("10.20.0.0/16")}}, "和「总部办公」都需要使用 10.20.0.0/16"},
	} {
		err := Conflict(tc.self, tc.plan, other, office, "总部办公")
		if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "/32") || !strings.HasSuffix(err.Error(), "或改用 SOCKS5 模式。") {
			t.Errorf("want %q, got %v", tc.want, err)
		}
	}
}

func TestConflict(t *testing.T) {
	ip := netip.MustParseAddr
	a, b := ip("192.168.1.1"), ip("192.168.1.2")
	base := Plan{DNS: []netip.Addr{ip("10.0.0.1")}, Routes: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/16")}, Mappings: []string{"app.internal"}}
	for _, tc := range []struct {
		name string
		addr netip.Addr
		p    Plan
		want bool
	}{
		{"same IP", a, Plan{}, true},
		{"nested", b, Plan{Routes: []netip.Prefix{netip.MustParsePrefix("10.0.1.0/24")}}, true},
		{"route to peer IP", ip("10.0.0.9"), Plan{}, true},
		{"default DNS", b, Plan{DNS: []netip.Addr{ip("10.3.0.1")}}, true},
		{"mapping", b, Plan{Domains: []string{"App.internal"}}, true},
		{"mapping suffix", b, Plan{Mappings: []string{".app.internal"}}, true},
		{"split DNS", b, Plan{DNS: []netip.Addr{ip("10.3.0.1")}, Domains: []string{"other.internal"}}, false},
		{"disjoint", b, Plan{Routes: []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16")}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if (Conflict(a, base, tc.addr, tc.p, "") != nil) != tc.want || (Conflict(tc.addr, tc.p, a, base, "") != nil) != tc.want {
				t.Fatal("incorrect conflict result")
			}
		})
	}
}
