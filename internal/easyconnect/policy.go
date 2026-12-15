package easyconnect

import (
	"encoding/binary"
	"encoding/xml"
	"errors"
	"golang.org/x/net/dns/dnsmessage"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

type ResourceRule struct {
	Prefixes         []netip.Prefix
	Domain           string
	Protocol         byte
	MinPort, MaxPort uint16
}
type domainGrant struct {
	rule    ResourceRule
	expires time.Time
}
type ResourcePolicy struct {
	mu       sync.RWMutex
	rules    []ResourceRule
	dns      []netip.Addr
	grants   map[netip.Addr][]domainGrant
	addRoute func(netip.Addr) error
}

func parsePolicy(data []byte) (*ResourcePolicy, error) {
	var doc struct {
		Records []struct {
			Type  string `xml:"type,attr"`
			Host  string `xml:"host,attr"`
			Port  string `xml:"port,attr"`
			Proto string `xml:"proto,attr"`
		} `xml:"Rcs>Rc"`
	}
	if err := xml.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	r, err := parseResources(data)
	if err != nil {
		return nil, err
	}
	p := &ResourcePolicy{dns: r.DNS, grants: map[netip.Addr][]domainGrant{}}
	for _, record := range doc.Records {
		if record.Type != "1" && record.Type != "2" {
			continue
		}
		var protocol byte
		switch record.Proto {
		case "", "-1":
			protocol = 0
		case "0":
			protocol = 6
		case "1":
			protocol = 17
		case "2":
			protocol = 1
		default:
			continue
		}
		hosts := strings.Split(record.Host, ";")
		ports := strings.Split(record.Port, ";")
		if record.Port != "" && len(hosts) != len(ports) {
			return nil, errors.New("VPN resource host/port count mismatch")
		}
		for i, host := range hosts {
			host = strings.TrimSpace(host)
			if host == "" {
				continue
			}
			rule := ResourceRule{Protocol: protocol, MinPort: 0, MaxPort: 65535}
			if record.Port != "" {
				a, b, ok := strings.Cut(ports[i], "~")
				if !ok {
					b = a
				}
				lo, e1 := strconv.ParseUint(a, 10, 16)
				hi, e2 := strconv.ParseUint(b, 10, 16)
				if e1 != nil || e2 != nil || lo > hi {
					return nil, errors.New("invalid VPN resource ports")
				}
				rule.MinPort, rule.MaxPort = uint16(lo), uint16(hi)
			}
			if a, b, ok := strings.Cut(host, "~"); ok {
				first, e1 := netip.ParseAddr(a)
				last, e2 := netip.ParseAddr(b)
				if e1 != nil || e2 != nil || !first.Is4() || !last.Is4() || last.Less(first) {
					return nil, errors.New("invalid resource range")
				}
				rule.Prefixes = rangePrefixes(first, last)
			} else if prefix, e := netip.ParsePrefix(host); e == nil && prefix.Addr().Is4() {
				rule.Prefixes = []netip.Prefix{prefix.Masked()}
			} else {
				if strings.Contains(host, "://") {
					u, e := url.Parse(host)
					if e != nil {
						return nil, e
					}
					host = u.Host
				}
				host = strings.SplitN(host, "/", 2)[0]
				if h, port, e := net.SplitHostPort(host); e == nil {
					host = h
					n, e := strconv.ParseUint(port, 10, 16)
					if e != nil {
						return nil, e
					}
					rule.MinPort, rule.MaxPort = uint16(n), uint16(n)
				}
				if ip, e := netip.ParseAddr(host); e == nil && ip.Is4() {
					rule.Prefixes = []netip.Prefix{netip.PrefixFrom(ip, 32)}
				} else {
					rule.Domain = strings.ToLower(strings.TrimSuffix(host, "."))
				}
			}
			p.rules = append(p.rules, rule)
		}
	}
	for host, ips := range r.Hosts {
		for _, ip := range ips {
			if err := p.Learn(host, ip, 86400); err != nil {
				return nil, err
			}
		}
	}
	return p, nil
}
func domainMatches(pattern, name string) bool {
	pattern = strings.TrimSuffix(strings.ToLower(pattern), ".")
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	if strings.HasPrefix(pattern, "*.") || strings.HasPrefix(pattern, ".") {
		suffix := strings.TrimPrefix(strings.TrimPrefix(pattern, "*"), ".")
		return name == suffix || strings.HasSuffix(name, "."+suffix)
	}
	return pattern == name
}
func (p *ResourcePolicy) Allow(packet []byte) bool {
	if len(packet) < 20 || packet[0]>>4 != 4 {
		return false
	}
	h := int(packet[0]&15) * 4
	if h < 20 || h > len(packet) || int(binary.BigEndian.Uint16(packet[2:4])) != len(packet) {
		return false
	}
	// Without fragment reassembly non-first fragments have no verifiable ports.
	if binary.BigEndian.Uint16(packet[6:8])&0x3fff != 0 {
		return false
	}
	proto := packet[9]
	if proto != 1 && proto != 6 && proto != 17 {
		return false
	}
	port := uint16(0)
	if proto != 1 {
		if len(packet) < h+4 {
			return false
		}
		port = binary.BigEndian.Uint16(packet[h+2 : h+4])
	}
	ip := netip.AddrFrom4([4]byte(packet[16:20]))
	p.mu.RLock()
	defer p.mu.RUnlock()
	for _, dns := range p.dns {
		if ip == dns && (proto == 6 || proto == 17) && port == 53 {
			return true
		}
	}
	matches := func(r ResourceRule) bool {
		return (r.Protocol == 0 || r.Protocol == proto) && (proto == 1 || port >= r.MinPort && port <= r.MaxPort)
	}
	for _, r := range p.rules {
		if matches(r) {
			for _, prefix := range r.Prefixes {
				if prefix.Contains(ip) {
					return true
				}
			}
		}
	}
	for _, g := range p.grants[ip] {
		if time.Now().Before(g.expires) && matches(g.rule) {
			return true
		}
	}
	return false
}
func (p *ResourcePolicy) SetRouteHandler(fn func(netip.Addr) error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.addRoute = fn
}
func (p *ResourcePolicy) Learn(domain string, ip netip.Addr, ttl uint32) error {
	if !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	var grants []domainGrant
	for _, r := range p.rules {
		if r.Domain != "" && domainMatches(r.Domain, domain) {
			grants = append(grants, domainGrant{r, time.Now().Add(time.Duration(max(ttl, 1)) * time.Second)})
		}
	}
	if len(p.grants) >= 4096 {
		for addr, values := range p.grants {
			alive := values[:0]
			for _, g := range values {
				if time.Now().Before(g.expires) {
					alive = append(alive, g)
				}
			}
			if len(alive) == 0 {
				delete(p.grants, addr)
			} else {
				p.grants[addr] = alive
			}
		}
		if _, exists := p.grants[ip]; !exists && len(p.grants) >= 4096 {
			return errors.New("VPN domain address limit exceeded")
		}
	}
	if len(grants) == 0 {
		return nil
	}
	if p.addRoute != nil {
		if err := p.addRoute(ip); err != nil {
			return err
		}
	}
	current := p.grants[ip][:0]
	for _, g := range p.grants[ip] {
		if time.Now().Before(g.expires) && !domainMatches(g.rule.Domain, domain) {
			current = append(current, g)
		}
	}
	p.grants[ip] = append(current, grants...)
	return nil
}

// ObserveDNS accepts answers only from configured VPN DNS servers, port 53.
func (p *ResourcePolicy) ObserveDNS(packet []byte) error {
	if len(packet) < 28 || packet[0]>>4 != 4 || packet[9] != 17 {
		return nil
	}
	h := int(packet[0]&15) * 4
	if h < 20 || len(packet) < h+8 || binary.BigEndian.Uint16(packet[h:h+2]) != 53 {
		return nil
	}
	if binary.BigEndian.Uint16(packet[6:8])&0x3fff != 0 {
		return nil
	}
	source := netip.AddrFrom4([4]byte(packet[12:16]))
	valid := false
	for _, ip := range p.dns {
		if ip == source {
			valid = true
		}
	}
	if !valid {
		return nil
	}
	var msg dnsmessage.Message
	if msg.Unpack(packet[h+8:]) != nil || !msg.Header.Response || msg.Header.RCode != dnsmessage.RCodeSuccess {
		return nil
	}
	for _, q := range msg.Questions {
		names := map[string]bool{strings.ToLower(q.Name.String()): true}
		for i := 0; i < len(msg.Answers); i++ {
			for _, a := range msg.Answers {
				if c, ok := a.Body.(*dnsmessage.CNAMEResource); ok && names[strings.ToLower(a.Header.Name.String())] {
					names[strings.ToLower(c.CNAME.String())] = true
				}
			}
		}
		for _, a := range msg.Answers {
			if ip, ok := a.Body.(*dnsmessage.AResource); ok && names[strings.ToLower(a.Header.Name.String())] {
				if err := p.Learn(q.Name.String(), netip.AddrFrom4(ip.A), a.Header.TTL); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func (p *ResourcePolicy) SetDNS(servers []netip.Addr) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.dns = append([]netip.Addr{}, servers...)
}
