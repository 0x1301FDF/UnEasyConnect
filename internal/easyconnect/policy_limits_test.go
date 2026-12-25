package easyconnect

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"testing"

	diag "uneasyconnect/internal/diagnostic"
)

// Numeric values are permitted only in a complete typed DEBUG event.
var policyEndpointEvent = regexp.MustCompile(`(?m)\[DEBUG\] session=[0-9]+ easyconnect\.policy\.endpoint record=[0-9]+ item=[0-9]+ ip=[0-9]+(\.[0-9]+){3} proto=(tcp|udp|icmp|any) inline=[0-9]+ independent=[0-9]+~[0-9]+ pair=(match|conflict) guard=(restricted|isolated|rejected) retained=(true|false)$`)

const (
	restrictedApp = `<Rc id="app" type="1" svc="http" proto="0" host="192.0.2.10:18080/x;192.0.2.10:18080/x" port="18080;80"/>`
	restrictedURL = `<Rc id="url" type="1" svc="other" proto="0" host="https://192.0.2.11:9443/x?redacted-value;https://192.0.2.11:8443/y;https://192.0.2.11:8443/z" port="9443;80~90;8443"/>`
	isolatedL3    = `<Rc id="isolated" type="2" svc="other" proto="0" host="https://192.0.2.12:9000/x;https://192.0.2.12:9000/y" port="80;443"/>`
	regularRule   = `<Rc id="regular" type="2" svc="other" proto="0" host="198.51.100.1" port="443"/>`
)

func parseTestResources(t *testing.T, rows, extra string) (*ResourcePolicy, string, error) {
	t.Helper()
	var log strings.Builder
	ctx := diag.WithSink(t.Context(), func(s string) { log.WriteString(s + "\n") })
	p, e := parsePolicyWithContext(diag.Start(ctx, "easyconnect"), []byte("<Resource><Rcs>"+rows+"</Rcs>"+extra+"</Resource>"))
	output := log.String()
	other := policyEndpointEvent.ReplaceAllString(output, "") + fmt.Sprint(e)
	for _, secret := range []string{"192.0.2.", "private.example", "redacted-value", "18080", "8443", "<Rc", "private-id"} {
		if strings.Contains(other, secret) {
			t.Fatal("sensitive diagnostic")
		}
	}
	return p, output, e
}

func TestPolicyRestrictedEndpoints(t *testing.T) {
	// Overlap every guarded destination with a subnet and an alias. Neither
	// those rules nor subsequent DNS learning may widen the surviving pairs.
	rows := restrictedApp + restrictedURL + isolatedL3 +
		`<Rc id="net" type="2" proto="-1" host="192.0.2.0/24" port="0~65535"/>
 <Rc id="alias" type="2" proto="-1" host="private.example" port="0~65535"/>`
	const dns = `<Dns data="1:private.example:192.0.2.12"/>`
	for mask := range 8 {
		var excluded []string
		for i, id := range []string{"app", "url", "isolated"} {
			if mask&(1<<i) != 0 {
				excluded = append(excluded, id)
			}
		}
		sd := `<SD><Global enable="0" SDRedirectFile="redacted-value"/><Policy id="net"/><DesktopFormat safedesk="1"/><Internet cookies="0"/><iplist iplist=""/><rclist rclist=""/></SD>`
		if len(excluded) > 0 {
			sd = `<SD><Global enable="1"/><rclist rclist="` + strings.Join(excluded, ",") + `"/></SD>`
		}
		p, log, e := parseTestResources(t, rows, sd+dns)
		if e != nil || !p.Restricted() || len(p.RestrictedAddresses()) != 3 || !strings.Contains(log, "conflicts=4 guarded=3") {
			t.Fatal(e, log)
		}
		if mask == 0 && !strings.Contains(log, "retained=3 isolated=1") {
			t.Fatal(log)
		}
		if !p.RestrictedDNS([]netip.Addr{netip.MustParseAddr("::ffff:192.0.2.12")}) {
			t.Fatal("mapped DNS address")
		}
		if err := p.Learn("PRIVATE.example.", netip.MustParseAddr("198.51.100.50"), 60); err != nil || p.Allow(policyPacket("198.51.100.50", 6, 443)) {
			t.Fatal("guarded alias moved")
		}
		if !p.Allow(policyPacket("192.0.2.20", 17, 53)) {
			t.Fatal("unrelated rule lost")
		}
		for i, ip := range p.RestrictedAddresses() {
			if !slices.Contains(p.view.Routes, netip.PrefixFrom(ip, 32)) {
				t.Fatal("guarded route missing")
			}
			if e := p.Learn("private.example", ip, 60); e != nil {
				t.Fatal(e)
			}
			if p.Allow(policyPacket(ip.String(), 1, 0)) {
				t.Fatal("ICMP allowed")
			}
			for n := range 65536 {
				want := mask&(1<<i) == 0 && (i == 0 && n == 18080 || i == 1 && (n == 8443 || n == 9443))
				if p.Allow(policyPacket(ip.String(), 6, uint16(n))) != want || p.Allow(policyPacket(ip.String(), 17, uint16(n))) {
					t.Fatalf("unexpected grant, mask %d target %d", mask, i)
				}
			}
		}
		if (&Tunnel{Policy: p, IP: netip.MustParseAddr("198.51.100.2"), heartbeatIP: p.RestrictedAddresses()[0]}).dataHeartbeatPacket() != nil {
			t.Fatal("guarded heartbeat")
		}
	}
}

func TestPolicyMixedTargets(t *testing.T) {
	const mixed = `<Rc id="mixed" type="1" proto="0" host="https://private.example/x#anchor;private.example;private.example" port="443;80;443"/>
 <Rc id="other" type="1" proto="0" host="other.example/path;https://192.0.2.44/path;192.0.2.77" port="8080;443;9090"/>
 <Rc id="query" type="1" proto="0" host="https://example.test/x?continue=z;192.0.2.66" port="443;8080"/>
 <Rc id="inline" type="1" proto="-1" host="192.0.2.55:9091"/>
 <Rc id="dangling" type="2" proto="0" host="192.0.2.56:" port="444"/>`
	p, log, err := parseTestResources(t, mixed+isolatedL3, `<Dns data="1:private.example:192.0.2.42;1:other.example:192.0.2.43"/>`)
	if err != nil || !strings.Contains(log, "omitted_ambiguous=2") {
		t.Fatal(err, log)
	}
	for ip, ports := range map[string][]uint16{"192.0.2.42": {80, 443}, "192.0.2.43": {8080}, "192.0.2.44": {443}, "192.0.2.55": {9091}, "192.0.2.56": {444}, "192.0.2.66": {}, "192.0.2.77": {}} {
		for _, port := range []uint16{0, 80, 443, 444, 8080, 9090, 9091, 65535} {
			if p.Allow(policyPacket(ip, 6, port)) != slices.Contains(ports, port) || p.Allow(policyPacket(ip, 17, port)) {
				t.Fatal("changed ordinary grant")
			}
		}
	}
}

func TestPolicySelectionView(t *testing.T) {
	const sd = `<SD><Global enable="1"/><rclist rclist="regular,private-id"/></SD>`
	const rows = `<Rc id="private-id" type="1" proto="0" host="private.example" port="80"/>
 <Rc id="keep" type="1" proto="0" host="keep.example" port="443"/>`
	p, _, err := parseTestResources(t, rows+regularRule, sd+`<Dns data="1:keep.example:192.0.2.41;1:private.example:192.0.2.42"/>`)
	if err != nil {
		t.Fatal(err)
	}
	c := Client{resourceView: p.view}
	r, err := c.Resources()
	if err != nil || len(r.Routes) != 1 || len(r.Hosts) != 1 || !p.Allow(policyPacket("192.0.2.41", 6, 443)) || p.Allow(policyPacket("192.0.2.42", 6, 80)) || p.Allow(policyPacket("198.51.100.1", 6, 443)) {
		t.Fatal("excluded rules or routes")
	}
	r.Routes[0] = netip.Prefix{}
	r.Hosts["keep.example"][0] = netip.Addr{}
	if !p.view.Routes[0].IsValid() || !p.view.Hosts["keep.example"][0].IsValid() {
		t.Fatal("plan mutated policy")
	}
}

func TestPolicyUnsafeRecovery(t *testing.T) {
	replace := func(a, b string) string { return strings.ReplaceAll(restrictedApp, a, b) }
	for _, tc := range []struct{ name, rows, extra string }{
		{"missing id", replace(`id="app"`, ""), ""},
		{"duplicate id", restrictedApp + restrictedApp, ""},
		{"duplicate target", replace(`id="app"`, `id="other"`) + restrictedApp, ""},
		{"wrong protocol", replace(`proto="0"`, `proto="1"`), ""},
		{"unknown service", replace(`svc="http"`, `svc="unknown"`), ""},
		{"domain", replace("192.0.2.10", "private.example"), ""},
		{"userinfo", replace("192.0.2.10", "http://private-id@192.0.2.10"), ""},
		{"mixed ip", strings.Replace(restrictedApp, "192.0.2.10", "192.0.2.11", 1), ""},
		{"mixed schema", strings.Replace(restrictedApp, "192.0.2.10", "https://192.0.2.10", 1), ""},
		{"zero", replace("18080;80", "18080;0~80"), ""},
		{"invalid last field", replace("18080;80", "80;70000"), ""},
		{"unpaired", replace("18080;80", "80"), ""},
		{"unsupported address", restrictedApp + `<Rc id="other" type="1" proto="0" host="https://private-id@private.example" port="8080"/>`, ""},
		{"empty middle", restrictedApp + `<Rc id="other" type="1" proto="0" host="one;;two" port="80;;80"/>`, ""},
		{"bad mask", restrictedApp + `<Rc id="other" type="2" proto="0" host="192.0.2.20/99" port="443"/>`, ""},
		{"dns", restrictedApp, `<Dns dnsserver="192.0.2.10"/>`},
		{"wrong SD location", "", `<Wrapper><SD><Global enable="1"/><rclist rclist="regular"/></SD></Wrapper>`},
		{"unknown excluded id", "", `<SD><Global enable="1"/><rclist rclist="private-id"/></SD>`},
		{"only excluded", "", `<SD><Global enable="1"/><rclist rclist="regular"/></SD>`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, _, err := parseTestResources(t, regularRule+tc.rows, tc.extra)
			if p != nil || err == nil {
				t.Fatal("unexpected partial policy")
			}
		})
	}
	for _, rows := range []string{
		isolatedL3,
		isolatedL3 + strings.NewReplacer("192.0.2.12", "192.0.2.13", "isolated", "second").Replace(isolatedL3) + `<Rc id="both" type="2" proto="0" host="192.0.2.12/31" port="443"/>`,
	} {
		p, log, err := parseTestResources(t, rows, "")
		if p != nil || err == nil || !strings.Contains(log, "no_usable_rules") {
			t.Fatal("all targets isolated")
		}
	}
}
