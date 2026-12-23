package mappingdns

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

// LookupIPv4 bypasses the local mapping listener. Only explicitly routed VPN
// DNS servers may supply the backing address for a virtual domain.
func LookupIPv4(ctx context.Context, servers []netip.Addr, host string) (netip.Addr, error) {
	name, err := dnsmessage.NewName(host + ".")
	if err != nil {
		return netip.Addr{}, err
	}
	var id [2]byte
	rand.Read(id[:])
	q := dnsmessage.Message{Header: dnsmessage.Header{ID: binary.BigEndian.Uint16(id[:]), RecursionDesired: true}, Questions: []dnsmessage.Question{{Name: name, Class: dnsmessage.ClassINET, Type: dnsmessage.TypeA}}}
	wire, err := q.Pack()
	if err != nil {
		return netip.Addr{}, err
	}
	for _, ip := range servers {
		for _, network := range []string{"udp", "tcp"} {
			answer, err := exchangeDNS(ctx, wire, network, netip.AddrPortFrom(ip, 53))
			var m dnsmessage.Message
			if err != nil || m.Unpack(answer) != nil || m.RCode != dnsmessage.RCodeSuccess {
				break
			}
			if m.Truncated {
				continue
			}
			if addr, ok := answerIPv4(m, name.String()); ok {
				return addr, nil
			}
			break
		}
	}
	return netip.Addr{}, errors.New("no VPN DNS IPv4 answer for authorized domain")
}

func answerIPv4(m dnsmessage.Message, name string) (netip.Addr, bool) {
	for range 16 {
		next := ""
		for _, r := range m.Answers {
			if r.Header.Class != dnsmessage.ClassINET || !strings.EqualFold(r.Header.Name.String(), name) {
				continue
			}
			switch v := r.Body.(type) {
			case *dnsmessage.AResource:
				return netip.AddrFrom4(v.A), true
			case *dnsmessage.CNAMEResource:
				next = v.CNAME.String()
			}
		}
		if next == "" {
			break
		}
		name = next
	}
	return netip.Addr{}, false
}
