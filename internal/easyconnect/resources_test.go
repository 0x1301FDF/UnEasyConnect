package easyconnect

import (
	"net/netip"
	"testing"
)

func TestResourceRoutesAndDNS(t *testing.T) {
	r, err := parseResources([]byte(`<Resource><Rcs><Rc type="1" host="10.1.0.3~10.1.0.9;https://10.2.3.4:443;*.internal.example"/><Rc type="2" host="172.16.0.0/24"/></Rcs><Dns dnsserver="10.1.0.53;0.0.0.0" data="1:host.internal.example:10.3.4.5"/></Resource>`))
	if err != nil {
		t.Fatal(err)
	}
	if len(r.DNS) != 1 || len(r.Domains) != 2 {
		t.Fatalf("bad resources %+v", r)
	}
	for i := 0; i < 16; i++ {
		ip := netip.AddrFrom4([4]byte{10, 1, 0, byte(i)})
		covered := false
		for _, p := range r.Routes {
			covered = covered || p.Contains(ip)
		}
		if covered != (i >= 3 && i <= 9) {
			t.Fatal(ip)
		}
	}
}
func TestRangeFullIPv4(t *testing.T) {
	p := rangePrefixes(netip.MustParseAddr("0.0.0.0"), netip.MustParseAddr("255.255.255.255"))
	if len(p) != 1 || p[0].Bits() != 0 {
		t.Fatal(p)
	}
}
func TestInvalidResourceRange(t *testing.T) {
	_, err := parseResources([]byte(`<Resource><Rcs><Rc type="1" host="10.0.0.9~10.0.0.1"/></Rcs></Resource>`))
	if err == nil {
		t.Fatal("reverse range accepted")
	}
}

func TestStaticResourcesWithoutDNS(t *testing.T) {
	r, err := parseResources([]byte(`<Resource><Rcs/><Dns data="1:APP.Internal.:10.0.0.1;1:app.internal:10.0.0.2;bad;1:*.bad:10.0.0.3;1:bad:127.0.0.1;1:v6:::1"/></Resource>`))
	if err != nil {
		t.Fatal(err)
	}
	if len(r.DNS) != 0 || len(r.Hosts) != 1 || len(r.Hosts["app.internal"]) != 2 {
		t.Fatalf("%+v", r)
	}
}

func TestStaticMappingDoesNotBypassPolicy(t *testing.T) {
	p, err := parsePolicy([]byte(`<Resource><Rcs><Rc type="1" proto="0" host="app.internal" port="443"/></Rcs><Dns data="1:app.internal:10.0.0.1;1:unallowed.internal:10.0.0.2"/></Resource>`))
	if err != nil {
		t.Fatal(err)
	}
	if !p.Allow(policyPacket("10.0.0.1", 6, 443)) || p.Allow(policyPacket("10.0.0.1", 6, 80)) || p.Allow(policyPacket("10.0.0.1", 17, 443)) || p.Allow(policyPacket("10.0.0.2", 6, 443)) {
		t.Fatal("static mapping bypassed resource policy")
	}
	// A manual mapping may resolve an existing domain resource to a different IP,
	// but must retain its protocol and port restrictions.
	if err := p.Learn("app.internal", netip.MustParseAddr("10.0.0.3"), 86400); err != nil {
		t.Fatal(err)
	}
	if !p.Allow(policyPacket("10.0.0.3", 6, 443)) || p.Allow(policyPacket("10.0.0.3", 6, 80)) {
		t.Fatal("manual mapping changed port restrictions")
	}
}
