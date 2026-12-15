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
