package easyconnect

import (
	"net/netip"
	"strings"
	"testing"

	diag "uneasyconnect/internal/diagnostic"
)

func TestDebugRouteRules(t *testing.T) {
	p, err := parsePolicy([]byte(`<Resource><Rcs>
	<Rc type="2" proto="0" host="192.0.2.0/24" port="100~200"/>
	<Rc type="2" proto="1" host="203.0.113.7" port="53"/>
	<Rc type="1" proto="0" host="https://private.example/?token=secret" port="443"/>
	</Rcs></Resource>`))
	if err != nil {
		t.Fatal(err)
	}
	var log strings.Builder
	ctx := diag.Start(diag.WithSink(t.Context(), func(s string) { log.WriteString(s) }), "easyconnect")
	p.DebugRouteRules(ctx, []netip.Prefix{netip.MustParsePrefix("192.0.2.8/32")})
	if !strings.Contains(log.String(), "prefix=192.0.2.0/24 protocol=6 ports=100~200") || strings.Contains(log.String(), "203.0.113.7") || strings.Contains(log.String(), "private") || strings.Contains(log.String(), "secret") {
		t.Fatal(log.String())
	}
}

func TestPolicyEndpointDebug(t *testing.T) {
	const second = `<Rc id="private-id" type="1" svc="other" proto="0" host="` +
		`https://192.0.2.11:9443/x?redacted-value;https://192.0.2.11:8443/y;https://192.0.2.11:8443/z;` +
		`https://192.0.2.11:9443/x;https://192.0.2.11:9443/x;https://192.0.2.11:9443/x;` +
		`https://192.0.2.11:9443/x;https://192.0.2.11:9443/x" port="9443;80~90;8443;80;80;80;80;80"/>`
	const rows = regularRule + restrictedApp + second + isolatedL3
	p, log, err := parseTestResources(t, rows, "")
	if err != nil || !p.Restricted() || strings.Count(log, "easyconnect.policy.endpoint ") != 12 || len(policyEndpointEvent.FindAllString(log, -1)) != 12 {
		t.Fatal(err, log)
	}
	for _, want := range []string{
		"conflicts=9 guarded=3 retained=3 isolated=1",
		"record=2 item=1 ip=192.0.2.10 proto=tcp inline=18080 independent=18080~18080 pair=match guard=restricted retained=true",
		"record=2 item=2 ip=192.0.2.10 proto=tcp inline=18080 independent=80~80 pair=conflict guard=restricted retained=true",
		"record=3 item=2 ip=192.0.2.11 proto=tcp inline=8443 independent=80~90 pair=conflict guard=restricted retained=true",
		"record=4 item=1 ip=192.0.2.12 proto=tcp inline=9000 independent=80~80 pair=conflict guard=isolated retained=false",
	} {
		if !strings.Contains(log, want) {
			t.Fatalf("missing %s in %s", want, log)
		}
	}
	if strings.Contains(log, "198.51.100.1") || strings.Contains(log, "https://") {
		t.Fatal("ordinary target or URL logged")
	}
	_, log, err = parseTestResources(t, rows, `<SD><Global enable="1"/><rclist rclist="app"/></SD>`)
	if err != nil || !strings.Contains(log, "pair=match guard=isolated retained=false") {
		t.Fatal(err, log)
	}
	_, log, err = parseTestResources(t, regularRule, "")
	if err != nil || strings.Contains(log, "easyconnect.policy.endpoint") {
		t.Fatal("ordinary policy produced endpoint details")
	}
}

func TestPolicyEndpointRejected(t *testing.T) {
	for _, tc := range []struct{ name, rows, extra, proto string }{
		{"protocol", strings.ReplaceAll(restrictedApp, `proto="0"`, `proto="1"`), "", "udp"},
		{"late DNS failure", restrictedApp, `<Dns dnsserver="192.0.2.10"/>`, "tcp"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, log, err := parseTestResources(t, tc.rows, tc.extra)
			want := "record=1 item=2 ip=192.0.2.10 proto=" + tc.proto + " inline=18080 independent=80~80 pair=conflict guard=rejected retained=false"
			if p != nil || err == nil || !strings.Contains(log, want) || strings.Count(log, "easyconnect.policy.endpoint ") != 1 {
				t.Fatal(err, log)
			}
		})
	}
}

func TestPolicyEndpointSkipsUntrustedAuthorities(t *testing.T) {
	for _, row := range []string{
		`host="private.example:8443" port="80"`,
		`host="https://private-id:redacted-value@192.0.2.10:8443/x" port="80"`,
		`host="https://private.example/x?redacted-value;192.0.2.10:8443" port="443;80"`,
		`host="https://private.example/x#redacted-value;https://192.0.2.10:8443/x" port="443;80"`,
	} {
		p, log, err := parseTestResources(t, `<Rc type="1" proto="0" `+row+`/>`, "")
		if err == nil || p != nil || !strings.Contains(log, "reason=port_conflict") || strings.Contains(log, "easyconnect.policy.endpoint") {
			t.Fatal(err, log)
		}
	}
}

func TestPolicyEndpointBound(t *testing.T) {
	// A conflict beyond the limit must still be visible, even across records.
	const target = "192.0.2.10:8443"
	row := `<Rc id="long" type="1" svc="http" proto="0" host="` + strings.Repeat(target+";", maxPolicyEndpoints) + target +
		`" port="` + strings.Repeat("8443;", maxPolicyEndpoints) + `80"/>`
	_, log, err := parseTestResources(t, row+isolatedL3, "")
	if err != nil || strings.Count(log, "easyconnect.policy.endpoint record=") != maxPolicyEndpoints ||
		strings.Count(log, "pair=conflict") != 3 || !strings.Contains(log, "easyconnect.policy.endpoint omitted=3") {
		t.Fatal(err, log)
	}
}
