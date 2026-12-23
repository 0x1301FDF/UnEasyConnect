package atrust

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"

	"uneasyconnect/internal/atrustref/internal/zctcpip"
)

func tunSYN(port uint16) zctcpip.IPv4Packet {
	p := make(zctcpip.IPv4Packet, 40)
	p[0], p[8], p[9], p[32], p[33] = 0x45, 64, 6, 0x50, 2
	p.SetTotalLength(uint16(len(p)))
	p.SetSourceIP(net.ParseIP("192.0.2.8"))
	binary.BigEndian.PutUint16(p[20:], 40001)
	binary.BigEndian.PutUint16(p[22:], port)
	rewriteIP(p, netip.MustParseAddr("10.20.0.1"), false)
	return p
}

func TestTUNFragmentAuthorization(t *testing.T) {
	packet := tunSYN(443)
	makePart := func(start, end int, more bool) zctcpip.IPv4Packet {
		p := zctcpip.IPv4Packet(append(bytes.Clone(packet[:20]), packet[20+start:20+end]...))
		p.SetTotalLength(uint16(len(p)))
		binary.BigEndian.PutUint16(p[6:], uint16(start/8))
		if more {
			p[6] |= 0x20
		}
		p.ResetChecksum()
		return p
	}
	var f fragments
	last := makePart(8, 20, false)
	first := makePart(0, 8, true)
	if validTransportPacket(first) || validTransportPacket(last) || f.assemble(last) != nil {
		t.Fatal("routed partial packet")
	}
	if out := f.assemble(first); !bytes.Equal(out, packet) || !validTransportPacket(out) {
		t.Fatal(out)
	}
	if f.assemble(makePart(0, 16, true)) != nil || f.assemble(last) != nil || len(f.sets) != 0 {
		t.Fatal("accepted overlap")
	}
	for _, p := range []zctcpip.IPv4Packet{nil, packet[:12], makePart(0, 9, true), makePart(0, 0, false)} {
		if validTransportPacket(f.assemble(p)) {
			t.Fatal("accepted invalid packet")
		}
	}
}
