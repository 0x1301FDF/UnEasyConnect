package topsec

import (
	"encoding/json"
	"errors"
	"net"
	"net/netip"
)

// NetworkConfig is the authenticated gateway's assignment. ACL enforcement
// and route installation are separate; this must not imply a default route.
type NetworkConfig struct {
	Address    netip.Addr
	PrefixBits int
	DNS        []netip.Addr
	TunnelType int
}

func parseNetworkConfig(b []byte) (NetworkConfig, error) {
	var r struct {
		Net struct {
			IP   string `json:"vip_v4"`
			Mask string `json:"vip_mask"`
			DNS1 string `json:"dns1_v4"`
			DNS2 string `json:"dns2_v4"`
			Type int    `json:"tunnel_type"`
		} `json:"net_param"`
	}
	var result NetworkConfig
	if len(b) > 1<<20 || json.Unmarshal(b, &r) != nil {
		return result, errors.New("invalid TopSAP network configuration")
	}
	ip, e := netip.ParseAddr(r.Net.IP)
	if e != nil || !ip.Is4() || ip.IsUnspecified() || ip.IsMulticast() {
		return result, errors.New("invalid TopSAP assigned IPv4")
	}
	mask := net.ParseIP(r.Net.Mask).To4()
	if mask == nil {
		return result, errors.New("invalid TopSAP subnet mask")
	}
	ones, bits := net.IPMask(mask).Size()
	if bits != 32 {
		return result, errors.New("noncontiguous TopSAP subnet mask")
	}
	result = NetworkConfig{Address: ip, PrefixBits: ones, TunnelType: r.Net.Type}
	for _, s := range []string{r.Net.DNS1, r.Net.DNS2} {
		if s == "" || s == "0.0.0.0" {
			continue
		}
		a, e := netip.ParseAddr(s)
		if e != nil || !a.Is4() || a.IsMulticast() {
			return NetworkConfig{}, errors.New("invalid TopSAP DNS server")
		}
		if len(result.DNS) == 0 || result.DNS[0] != a {
			result.DNS = append(result.DNS, a)
		}
	}
	return result, nil
}

// AssignedDNS reads the authenticated network assignment independently of route ACLs.
func (c *Client) AssignedDNS() ([]netip.Addr, error) {
	cfg, err := parseNetworkConfig(c.loginInfo)
	return cfg.DNS, err
}
