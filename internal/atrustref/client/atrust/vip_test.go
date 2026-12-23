package atrust

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"uneasyconnect/internal/atrustref/internal/zctcpip"
	"uneasyconnect/internal/easyconnect"
	"uneasyconnect/internal/vpn"
)

func TestVIPChangeOnActiveSocket(t *testing.T) {
	for _, mode := range []string{"socks", "tun"} {
		t.Run(mode, func(t *testing.T) {
			bridge, server, _ := tunFixture(t)
			tunnel := bridge.l3.l3Tunnel
			transport := &easyconnect.Tunnel{IP: tunnel.localIP, PacketConn: bridge.l3}
			dest := "10.20.0.2:53"
			if mode == "tun" {
				transport.PacketConn = bridge
				alias, err := bridge.Lookup(t.Context(), "api.corp.test")
				if err != nil {
					t.Fatal(err)
				}
				dest = alias.String() + ":443"
			}
			n, err := vpn.New(transport, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer n.Close()
			conn := tunEcho(t, n, "udp", dest)
			defer conn.Close()
			first := <-server.longRequests
			if first.IP.SrcAddr != "192.0.2.8" {
				t.Fatal(first.IP)
			}
			tunnel.connsMu.Lock()
			line := tunnel.conns["g"]
			tunnel.connsMu.Unlock()
			exchange := func() {
				t.Helper()
				conn.SetDeadline(time.Now().Add(2 * time.Second))
				if _, err := conn.Write([]byte("ok")); err != nil {
					t.Fatal(err)
				}
				var reply [2]byte
				if _, err := io.ReadFull(conn, reply[:]); err != nil || string(reply[:]) != "ok" {
					t.Fatal("could not use existing socket", reply, err)
				}
			}
			for _, ip := range []string{"192.0.2.9", "192.0.2.10", "192.0.2.8"} {
				line.handleSecondVipResp(0, []byte(`{"data":{"vip":"`+ip+`"}}`))
				if current, err := bridge.client.IP(); err != nil || current.String() != ip || tunnel.ip.String() != ip {
					t.Fatal(current, tunnel.ip, err)
				}
				exchange()
				select {
				case req := <-server.longRequests:
					if req.IP.SrcAddr != ip || req.IP.SrcPort != first.IP.SrcPort || req.Domain != first.Domain || req.AppID != first.AppID {
						t.Fatal("incorrect authorization after changing VIP", req.IP)
					}
				default:
					t.Fatal("reused a token for the previous VIP")
				}
				line.handleSecondVipResp(1, []byte(`{"vip":"192.0.2.11"}`))
				line.handleSecondVipResp(0, []byte(`{"vip":"0.0.0.0"}`))
				line.handleSecondVipResp(0, []byte(`{"vip6":"2001:db8::2"}`))
				line.handleSecondVipResp(0, []byte(`{"vip":"`+ip+`"}`))
				exchange()
				if len(server.longRequests) != 0 {
					t.Fatal("duplicate or unusable VIP reset the live flow")
				}
			}
		})
	}
}

func TestVIPChangeInvalidatesPendingFrames(t *testing.T) {
	bridge, _, _ := tunFixture(t)
	tunnel := bridge.l3.l3Tunnel
	mgr, err := tunnel.getConntrackMgr("g", nodeLine{})
	if err != nil {
		t.Fatal(err)
	}
	var sent [][]byte
	line := &l3TunnelConn{conntrackMgr: mgr, onVIP: tunnel.updateVIP, writeFrameHook: func(frame []byte) error {
		packets, err := parseDataPayload(frame[2:])
		sent = append(sent, packets...)
		return err
	}}
	p := tunSYN(8443)
	original := bytes.Clone(p)
	meta, err := buildPacketMeta(p)
	if err != nil {
		t.Fatal(err)
	}
	meta.key = connTrackKey(meta)
	write := func() *conntrack {
		t.Helper()
		if err := line.WritePacket(meta, "long", "g", p); err != nil {
			t.Fatal(err)
		}
		jobs, _ := mgr.nextAuthBatch(1)
		if len(jobs) != 1 {
			t.Fatal("expected a new authorization")
		}
		return jobs[0].conntrack
	}
	old := write()
	line.handleSecondVipResp(0, []byte(`{"vip":"192.0.2.9"}`))
	next := write()
	stale, _ := json.Marshal(authResponseIP{Data: authResponseIPData{
		ConntrackHash: old.authID, ConnectToken: "old",
		IP: authIP{Atype: authIPType(meta.atype), Protocol: meta.proto, SrcAddr: next.authMeta.srcIP.String(), SrcPort: meta.srcPort, DestAddr: meta.dstIP.String(), DestPort: meta.dstPort},
	}})
	line.handleAuthResp(0, stale)
	if err := line.writeAuthenticatedPacket(old, old.authMeta, "long", "g", "old", p); err != nil {
		t.Fatal(err)
	}
	if old.authID == next.authID || len(old.pending) != 0 || len(sent) != 0 {
		t.Fatal("old VIP reused a token or retained a pending frame")
	}
	line.completeAuthentication(next.authID, "new", nil)
	if len(sent) != 1 || !bytes.Equal(original, p) {
		t.Fatal("expected one frame and an unchanged local packet")
	}
	wire := zctcpip.IPv4Packet(sent[0])
	if wire.SourceIP().String() != "192.0.2.9" || zctcpip.Checksum(0, wire[:20]) != [2]byte{} || zctcpip.Checksum(wire.PseudoSum(), wire.Payload()) != [2]byte{} {
		t.Fatal("incorrect source or checksum on wire", wire)
	}
	wire.SetSourceIP(meta.dstIP)
	binary.BigEndian.PutUint16(wire.Payload(), meta.dstPort)
	binary.BigEndian.PutUint16(wire.Payload()[2:], meta.srcPort)
	rewriteIP(wire, tunnel.localIP, false)
	if line.refreshIncomingConntrack(wire) {
		t.Fatal("delivered reply addressed to old VIP")
	}
	rewriteIP(wire, netip.MustParseAddr("192.0.2.9"), false)
	if !line.refreshIncomingConntrack(wire) || !wire.DestinationIP().Equal(meta.srcIP) ||
		zctcpip.Checksum(0, wire[:20]) != [2]byte{} || zctcpip.Checksum(wire.PseudoSum(), wire.Payload()) != [2]byte{} {
		t.Fatal("incorrect local TCP reply", wire)
	}
	mgr.close()
	line.handleSecondVipResp(0, []byte(`{"vip":"192.0.2.8"}`))
	if tunnel.ip.String() != "192.0.2.9" {
		t.Fatal("stale line reverted the VIP")
	}
}

func TestVIPChangeExplicitRebind(t *testing.T) {
	core := NewClient(ClientOptions{})
	defer core.Close()
	old, next := net.ParseIP("192.0.2.8"), net.ParseIP("192.0.2.9")
	core.setIP(old)
	tunnel, err := NewL3Tunnel(core)
	if err != nil {
		t.Fatal(err)
	}
	defer tunnel.Close()
	tunnel.updateVIP([]net.IP{old})
	core.SetIPUpdateHandler(func(net.IP) error { return net.ErrClosed })
	tunnel.updateVIP([]net.IP{next})
	if current, _ := core.IP(); !current.Equal(old) || !tunnel.ip.Equal(old) || !tunnel.vipList[0].Equal(old) {
		t.Fatal("partially committed a failed interface rebind")
	}
	core.SetIPUpdateHandler(func(ip net.IP) error {
		if !ip.Equal(next) {
			t.Fatal("wrong requested address")
		}
		ip[0] = 0
		return nil
	})
	tunnel.updateVIP([]net.IP{next})
	if current, _ := core.IP(); !current.Equal(next) || tunnel.localIP.String() != next.String() {
		t.Fatal("did not respect an explicit interface rebind")
	}
}

func TestConcurrentVIPUpdates(t *testing.T) {
	bridge, _, _ := tunFixture(t)
	tunnel := bridge.l3.l3Tunnel
	var wg sync.WaitGroup
	for i := range 32 {
		wg.Go(func() {
			tunnel.updateVIP([]net.IP{net.IPv4(192, 0, 2, byte(i+10))})
			if _, err := tunnel.getConntrackMgr("g", nodeLine{}); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	ip, err := bridge.client.IP()
	if err != nil || !ip.Equal(tunnel.ip) || !ip.Equal(tunnel.vipList[0]) {
		t.Fatal(ip, tunnel.ip, tunnel.vipList, err)
	}
	for _, group := range []string{"g", "late"} {
		m, err := tunnel.getConntrackMgr(group, nodeLine{})
		if err != nil || m.wireIP.String() != ip.String() || m.localIP != tunnel.localIP {
			t.Fatal(group, ip, err)
		}
	}
}
