package mappingdns

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func query(t *testing.T, name string, kind dnsmessage.Type) []byte {
	t.Helper()
	b, err := (&dnsmessage.Message{Header: dnsmessage.Header{ID: 123, RecursionDesired: true}, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: kind, Class: dnsmessage.ClassINET}}}).Pack()
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func exchange(t *testing.T, s *Server, network, name string, kind dnsmessage.Type) dnsmessage.Message {
	t.Helper()
	conn, err := net.DialTimeout(network, s.Address().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(2 * time.Second))
	b := query(t, name, kind)
	if network == "tcp" {
		var size [2]byte
		binary.BigEndian.PutUint16(size[:], uint16(len(b)))
		b = append(size[:], b...)
	}
	if _, err = conn.Write(b); err != nil {
		t.Fatal(err)
	}
	var reply []byte
	if network == "tcp" {
		var size [2]byte
		if _, err = io.ReadFull(conn, size[:]); err != nil {
			t.Fatal(err)
		}
		reply = make([]byte, int(binary.BigEndian.Uint16(size[:])))
		_, err = io.ReadFull(conn, reply)
	} else {
		reply = make([]byte, 4096)
		var n int
		n, err = conn.Read(reply)
		reply = reply[:n]
	}
	if err != nil {
		t.Fatal(err)
	}
	var m dnsmessage.Message
	if err = m.Unpack(reply); err != nil {
		t.Fatal(err)
	}
	return m
}
func TestUDPAndTCPMappings(t *testing.T) {
	s, err := Start(context.Background(), map[string][]netip.Addr{"app.internal": {netip.MustParseAddr("10.0.0.8")}}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, network := range []string{"udp", "tcp"} {
		m := exchange(t, s, network, "APP.Internal.", dnsmessage.TypeA)
		if m.Header.ID != 123 || !m.Header.Response || len(m.Answers) != 1 || m.Answers[0].Body.(*dnsmessage.AResource).A != [4]byte{10, 0, 0, 8} {
			t.Fatalf("%+v", m)
		}
		m = exchange(t, s, network, "app.internal.", dnsmessage.TypeAAAA)
		if m.Header.RCode != dnsmessage.RCodeSuccess || len(m.Answers) != 0 {
			t.Fatalf("AAAA: %+v", m)
		}
		m = exchange(t, s, network, "child.app.internal.", dnsmessage.TypeA)
		if m.Header.RCode != dnsmessage.RCodeServerFailure {
			t.Fatalf("subdomain incorrectly mapped: %+v", m)
		}
	}
	address := s.Address().String()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	conn, err := net.DialTimeout("tcp", address, time.Second)
	if err == nil {
		conn.Close()
		t.Fatal("listener left behind")
	}
}
func TestMalformedAndMismatchedDNS(t *testing.T) {
	s, err := Start(context.Background(), map[string][]netip.Addr{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if s.reply([]byte{1, 2, 3}, "udp") != nil {
		t.Fatal("accepted malformed query")
	}
	q := query(t, "app.internal.", dnsmessage.TypeA)
	var m dnsmessage.Message
	m.Unpack(q)
	m.Header.Response = true
	m.Header.ID++
	reply, _ := m.Pack()
	if _, err := validReply(q, reply, nil); err == nil {
		t.Fatal("accepted mismatched upstream reply")
	}
	m.Header.ID--
	m.Header.Truncated = true
	m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: m.Questions[0].Name, Class: dnsmessage.ClassINET, Type: dnsmessage.TypeA}, Body: &dnsmessage.AResource{A: [4]byte{10, 0, 0, 1}}}}
	reply, err = m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	partial := reply[:len(reply)-1]
	b, err := validReply(q, partial, nil)
	var truncated dnsmessage.Message
	if err != nil || truncated.Unpack(b) != nil || !truncated.Truncated || len(truncated.Answers) != 0 {
		t.Fatal("lost TCP retry signal", err)
	}
	partial[1]++
	if _, err := validReply(q, partial, nil); err == nil {
		t.Fatal("accepted mismatched truncated reply")
	}
}
func TestShutdownWithIdleTCPClient(t *testing.T) {
	s, err := Start(context.Background(), map[string][]netip.Addr{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.Dial("tcp", s.Address().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	done := make(chan struct{})
	go func() { s.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("idle client blocked shutdown")
	}
}

func TestUpstreamForwardUDPAndTCP(t *testing.T) {
	upstream, err := Start(context.Background(), map[string][]netip.Addr{"child.app.internal": {netip.MustParseAddr("10.0.0.9")}}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	local, err := Start(context.Background(), map[string][]netip.Addr{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	for _, network := range []string{"udp", "tcp"} {
		reply, err := local.forward(query(t, "child.app.internal.", dnsmessage.TypeA), network, upstream.Address())
		if err != nil {
			t.Fatal(err)
		}
		var m dnsmessage.Message
		if err = m.Unpack(reply); err != nil || len(m.Answers) != 1 || m.Answers[0].Body.(*dnsmessage.AResource).A != [4]byte{10, 0, 0, 9} {
			t.Fatalf("%+v %v", m, err)
		}
	}
}

type dynamicZone struct {
	name   string
	answer netip.Addr
}

func (z dynamicZone) MappingNames() []string                             { return []string{z.name} }
func (z dynamicZone) Lookup(context.Context, string) (netip.Addr, error) { return z.answer, nil }

func TestDynamicZones(t *testing.T) {
	var pool sharedDNS
	addr := netip.MustParseAddrPort("127.0.0.1:0")
	ip := netip.MustParseAddr
	first, err := pool.acquire(map[string][]netip.Addr{"a.test": {ip("10.0.0.1")}}, nil, addr, dynamicZone{".a.test", ip("198.18.0.1")}, dynamicZone{"www.a.test", ip("198.18.0.2")})
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := pool.acquire(nil, nil, addr, dynamicZone{".b.test", ip("198.18.1.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if _, err := pool.acquire(nil, nil, addr, dynamicZone{".a.test", ip("198.18.1.2")}); err == nil {
		t.Fatal("duplicate suffix")
	}
	for _, network := range []string{"udp", "tcp"} {
		for name, want := range map[string]string{"A.Test.": "10.0.0.1", "www.a.test.": "198.18.0.2", "sub.app.a.test.": "198.18.0.1", "host.b.test.": "198.18.1.1"} {
			r := exchange(t, pool.server, network, name, dnsmessage.TypeA)
			if len(r.Answers) != 1 || r.Answers[0].Body.(*dnsmessage.AResource).A != ip(want).As4() {
				t.Fatal(name, r)
			}
		}
		for _, name := range []string{"b.test.", "badb.test."} {
			if got := exchange(t, pool.server, network, name, dnsmessage.TypeA); got.RCode != dnsmessage.RCodeServerFailure {
				t.Fatal(got)
			}
		}
		if got := exchange(t, pool.server, network, "app.b.test.", dnsmessage.TypeAAAA); got.RCode != dnsmessage.RCodeSuccess || len(got.Answers) != 0 {
			t.Fatal(got)
		}
	}
	first.Close()
	if got := exchange(t, pool.server, "udp", "www.a.test.", dnsmessage.TypeA); len(got.Answers) != 0 {
		t.Fatal(got)
	}
	if got := exchange(t, pool.server, "udp", "host.b.test.", dnsmessage.TypeA); len(got.Answers) != 1 {
		t.Fatal(got)
	}
}

func TestDomainAnswerFollowsOnlyMatchingCNAME(t *testing.T) {
	entry := func(name string, body dnsmessage.ResourceBody) dnsmessage.Resource {
		return dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(name), Class: dnsmessage.ClassINET}, Body: body}
	}
	msg := dnsmessage.Message{Answers: []dnsmessage.Resource{
		entry("other.test.", &dnsmessage.AResource{A: [4]byte{10, 1, 0, 1}}),
		entry("service.test.", &dnsmessage.AResource{A: [4]byte{10, 1, 0, 2}}),
		entry("app.test.", &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName("Service.test.")}),
	}}
	if ip, ok := answerIPv4(msg, "APP.test."); !ok || ip.String() != "10.1.0.2" {
		t.Fatal(ip)
	}
	if _, ok := answerIPv4(msg, "unknown.test."); ok {
		t.Fatal("accepted unrelated address")
	}
}
