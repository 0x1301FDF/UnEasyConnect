package topsec

import (
	"encoding/json"
	"net/netip"
	"os"
	"testing"

	"uneasyconnect/internal/systemtun"
)

func routeFixture() map[string]any {
	return map[string]any{
		"net_param": map[string]any{"vip_v4": "2.2.0.5", "vip_mask": "255.255.0.0", "dns1_v4": "0.0.0.0", "dns2_v4": "0.0.0.0", "tunnel_type": 0, "acl_permit": 1},
		"acl_list":  []map[string]any{{"d_ip_v4": "0.0.0.0", "d_ip_v6": "10.20.30.68", "d_mask": "255.255.255.252", "exclusive_addr": "", "action": 0, "protocol": 6, "dport": 443, "sport": 0, "start_tm": 0, "end_tm": 86399, "week": 127}},
	}
}
func TestRouteACLUsesExtendedIPv4AndExclusions(t *testing.T) {
	doc := routeFixture()
	items := doc["acl_list"].([]map[string]any)
	items[0]["exclusive_addr"] = "10.20.30.69/255.255.255.255"
	// Native route topology includes deny entries too; gateway resolves precedence.
	duplicate := map[string]any{"d_ip_v4": "10.20.30.68", "d_ip_v6": "", "d_mask": "255.255.255.252", "action": 1}
	doc["acl_list"] = append(items, duplicate)
	data, _ := json.Marshal(doc)
	r, err := parseRouteResources(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Routes) != 1 || r.Routes[0].String() != "10.20.30.68/30" || len(r.Bypass) != 1 {
		t.Fatalf("unexpected routes: %+v", r)
	}
	p, err := systemtun.Normalize(systemtun.Plan{Routes: r.Routes, Bypass: r.Bypass, DNS: []netip.Addr{netip.MustParseAddr("10.20.30.69")}, Exclude: []netip.Addr{netip.MustParseAddr("10.20.30.70")}})
	if err != nil {
		t.Fatal(err)
	}
	for _, ip := range []string{"10.20.30.68", "10.20.30.69", "10.20.30.70", "10.20.30.71"} {
		covered := false
		for _, route := range p.Routes {
			covered = covered || route.Contains(netip.MustParseAddr(ip))
		}
		want := ip == "10.20.30.68" || ip == "10.20.30.71"
		if covered != want {
			t.Fatalf("route coverage for %s = %v", ip, covered)
		}
	}
}
func TestRouteACLRejectsUnsupportedData(t *testing.T) {
	for _, tc := range []struct {
		name, key string
		value     any
	}{
		{"bad mask", "d_mask", "255.0.255.0"}, {"IPv6", "d_ip_v6", "2001:db8::1"},
		{"bad extended overrides valid IPv4", "d_ip_v6", "not-an-address"},
		{"unknown action", "action", 2},
		{"missing action", "action", nil}, {"bad exclusion", "exclusive_addr", "10.0.0.1"},
		{"prefix exclusion unsupported", "exclusive_addr", "10.0.0.1/24"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := routeFixture()
			doc["acl_list"].([]map[string]any)[0][tc.key] = tc.value
			b, _ := json.Marshal(doc)
			if _, e := parseRouteResources(b); e == nil {
				t.Fatal("accepted malformed/unsupported ACL")
			}
		})
	}
	for _, key := range []string{"acl_permit", "tunnel_type"} {
		doc := routeFixture()
		doc["net_param"].(map[string]any)[key] = 9
		b, _ := json.Marshal(doc)
		if _, e := parseRouteResources(b); e == nil {
			t.Fatalf("accepted unknown %s", key)
		}
	}
	for _, acl := range []any{nil, []any{}, make([]map[string]any, 501)} {
		doc := routeFixture()
		doc["acl_list"] = acl
		b, _ := json.Marshal(doc)
		if _, e := parseRouteResources(b); e == nil {
			t.Fatal("accepted invalid list")
		}
	}
}
func TestAuthorizedCapturedRoutes(t *testing.T) {
	path := os.Getenv("TOPSEC_ROUTE_CAPTURE")
	if path == "" {
		t.Skip("private offline capture not provided")
	}
	b, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	r, e := parseRouteResources(b)
	if e != nil {
		t.Fatal(e)
	}
	p, e := systemtun.Normalize(systemtun.Plan{Routes: r.Routes, DNS: r.DNS, Bypass: r.Bypass})
	if e != nil {
		t.Fatal(e)
	}
	target := os.Getenv("TOPSEC_ROUTE_TARGET")
	ip, e := netip.ParseAddr(target)
	if e != nil {
		t.Fatal("set a route target IPv4")
	}
	for _, r := range p.Routes {
		if r.Contains(ip) {
			t.Logf("private capture covers supplied target; %d normalized routes", len(p.Routes))
			return
		}
	}
	t.Fatal("capture routes do not cover supplied target")
}

func TestRouteACLFullIPv4(t *testing.T) {
	doc := routeFixture()
	item := doc["acl_list"].([]map[string]any)[0]
	item["d_ip_v6"], item["d_mask"] = "0.0.0.0", "0.0.0.0"
	data, _ := json.Marshal(doc)
	r, err := parseRouteResources(data)
	if err != nil || len(r.Routes) != 1 || r.Routes[0].String() != "0.0.0.0/0" {
		t.Fatal(r, err)
	}
}
