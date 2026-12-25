package easyconnect

import (
	"bytes"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func dnsRouteReply(t *testing.T, ips ...netip.Addr) []byte {
	t.Helper()
	name := dnsmessage.MustNewName("app.internal.test.")
	msg := dnsmessage.Message{
		Header:    dnsmessage.Header{Response: true},
		Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
	}
	for _, ip := range ips {
		msg.Answers = append(msg.Answers, dnsmessage.Resource{
			Header: dnsmessage.ResourceHeader{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
			Body:   &dnsmessage.AResource{A: ip.As4()},
		})
	}
	return dnsPolicyReply(t, msg)
}

func dnsRouteTunnel(t *testing.T, packets ...[]byte) *Tunnel {
	t.Helper()
	p, err := parsePolicy([]byte(`<Resource><Rcs><Rc type="1" proto="0" host="app.internal.test" port="443"/></Rcs><Dns dnsserver="10.0.0.53"/></Resource>`))
	if err != nil {
		t.Fatal(err)
	}
	rx, peer := net.Pipe()
	tunnel := &Tunnel{Policy: p, rx: rx, ctx: t.Context()}
	t.Cleanup(func() { tunnel.Close() })
	go func() {
		defer peer.Close()
		peer.Write(bytes.Join(packets, nil))
	}()
	return tunnel
}

func TestReadPacketDropsUnroutableDNSReply(t *testing.T) {
	blocked := netip.MustParseAddr("192.0.2.11")
	allowed := netip.MustParseAddr("192.0.2.12")
	bad := dnsRouteReply(t, blocked, allowed)
	good := dnsRouteReply(t, allowed)
	app := policyPacket("192.0.2.2", 6, 443)
	// More replies than the channel recovery budget, all in one stream.
	tunnel := dnsRouteTunnel(t, bad, bad, bad, bad, app, good)
	p := tunnel.Policy
	conflict := errors.New("route conflict")
	p.SetRouteHandler(func(ip netip.Addr) error {
		if ip == blocked {
			return conflict
		}
		return nil
	})
	if err := p.ObserveDNS(bad); !errors.Is(err, conflict) {
		t.Fatalf("route failure lost its cause: %v", err)
	}
	if got, err := tunnel.ReadPacket(); err != nil || !bytes.Equal(got, app) {
		t.Fatalf("expected the next application packet after rejected replies: %v", err)
	}
	if len(p.grants) != 0 || p.Allow(policyPacket(blocked.String(), 6, 443)) {
		t.Fatal("unconfirmed DNS addresses were learned")
	}
	if got, err := tunnel.ReadPacket(); err != nil || !bytes.Equal(got, good) {
		t.Fatalf("subsequent routable DNS reply lost: %v", err)
	}
	if !p.Allow(policyPacket(allowed.String(), 6, 443)) || p.Allow(policyPacket(blocked.String(), 6, 443)) {
		t.Fatal("unexpected permissions after successful DNS reply")
	}
	if _, err := tunnel.ReadPacket(); !errors.Is(err, io.EOF) {
		t.Fatalf("transport error lost: %v", err)
	}
}

func TestReadPacketPreservesDNSPolicyError(t *testing.T) {
	reply := dnsRouteReply(t, netip.MustParseAddr("192.0.2.11"))
	tunnel := dnsRouteTunnel(t, reply)
	expires := time.Now().Add(time.Hour)
	for i := range 4096 {
		ip := netip.AddrFrom4([4]byte{10, 1, byte(i >> 8), byte(i)})
		tunnel.Policy.grants[ip] = []domainGrant{{expires: expires}}
	}
	if got, err := tunnel.ReadPacket(); got != nil || err == nil || err.Error() != "VPN domain address limit exceeded" {
		t.Fatalf("DNS policy error lost: %v", err)
	}
}
