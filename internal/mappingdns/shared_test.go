package mappingdns

import (
	"golang.org/x/net/dns/dnsmessage"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestSharedDNSIsolation(t *testing.T) {
	var pool sharedDNS
	addr := netip.MustParseAddrPort("127.0.0.1:0")
	open := func(name, ip string) *registration {
		r, err := pool.acquire(map[string][]netip.Addr{name: {netip.MustParseAddr(ip)}}, nil, addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { r.Close() })
		return r
	}
	a := open("a.internal", "10.0.0.1")
	b := open("b.internal", "10.0.0.2")
	if a.Address() != b.Address() {
		t.Fatal("listeners not shared")
	}
	if _, err := pool.acquire(map[string][]netip.Addr{"A.INTERNAL.": {netip.MustParseAddr("10.0.0.3")}}, nil, addr); err == nil {
		t.Fatal("accepted duplicate mapping")
	}
	for _, network := range []string{"tcp", "udp"} {
		m := exchange(t, pool.server, network, "a.internal.", dnsmessage.TypeA)
		if len(m.Answers) != 1 || m.Answers[0].Body.(*dnsmessage.AResource).A != [4]byte{10, 0, 0, 1} {
			t.Fatal(m)
		}
	}
	a.Close()
	if m := exchange(t, pool.server, "udp", "a.internal.", dnsmessage.TypeA); len(m.Answers) != 0 {
		t.Fatal("removed mapping still resolves")
	}
	if m := exchange(t, pool.server, "tcp", "b.internal.", dnsmessage.TypeA); len(m.Answers) != 1 || m.Answers[0].Body.(*dnsmessage.AResource).A != [4]byte{10, 0, 0, 2} {
		t.Fatal(m)
	}
	c := open("c.internal", "10.0.0.3")
	pool.server.fail(net.ErrClosed)
	for _, r := range []*registration{b, c} {
		select {
		case <-r.Errors():
		case <-time.After(time.Second):
			t.Fatal("listener failure not delivered")
		}
	}
	c.Close()
	b.Close()
	if conn, err := net.DialTimeout("tcp", b.Address().String(), time.Second); err == nil {
		conn.Close()
		t.Fatal("last close left socket open")
	}
}

func TestSharedDNSPortConflict(t *testing.T) {
	busy, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	var pool sharedDNS
	addr := busy.LocalAddr().(*net.UDPAddr).AddrPort()
	if _, err = pool.acquire(map[string][]netip.Addr{"a.internal": {netip.MustParseAddr("10.0.0.1")}}, nil, addr); err == nil {
		t.Fatal("missed busy UDP port")
	}
	tcp, err := net.Listen("tcp4", addr.String())
	if err != nil {
		t.Fatal("failed bind left TCP open", err)
	}
	tcp.Close()
}
