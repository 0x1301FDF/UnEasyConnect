package topsec

import (
	"strings"
	"testing"
)

func TestNetworkConfig(t *testing.T) {
	b := `{"net_param":{"vip_v4":"192.0.2.7","vip_mask":"255.255.255.0","dns1_v4":"192.0.2.1","dns2_v4":"192.0.2.1","tunnel_type":1}}`
	c, e := parseNetworkConfig([]byte(b))
	if e != nil || c.PrefixBits != 24 || c.Address.String() != "192.0.2.7" || len(c.DNS) != 1 {
		t.Fatal(c, e)
	}
	for _, s := range []string{`{}`, strings.Replace(b, "255.255.255.0", "255.0.255.0", 1), strings.Replace(b, "192.0.2.7", "0.0.0.0", 1), strings.Replace(b, "192.0.2.1", "bad", 1)} {
		if _, e := parseNetworkConfig([]byte(s)); e == nil {
			t.Fatal("accepted invalid config")
		}
	}
}

func TestAssignedDNSWithoutACL(t *testing.T) {
	c := &Client{loginInfo: []byte(`{"net_param":{"vip_v4":"10.1.1.2","vip_mask":"255.255.255.0","dns1_v4":"10.1.1.1","tunnel_type":1}}`)}
	if _, err := c.Resources(); err == nil {
		t.Fatal("unsupported routes accepted")
	}
	ips, err := c.AssignedDNS()
	if err != nil || len(ips) != 1 || ips[0].String() != "10.1.1.1" {
		t.Fatal(ips, err)
	}
}
