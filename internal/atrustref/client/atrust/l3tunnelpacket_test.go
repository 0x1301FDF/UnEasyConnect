package atrust

import (
	"encoding/binary"
	"fmt"
	"net"
	"sync"
	"testing"

	"uneasyconnect/internal/atrustref/internal/ipresource"
	"uneasyconnect/internal/atrustref/internal/zctcpip"
)

func TestL3WriteDropsUnmatchedPackets(t *testing.T) {
	tunnel := &L3Tunnel{resourceIndex: ipresource.New(nil)}
	packet := make(zctcpip.IPv4Packet, 40)
	packet[0] = 0x45
	binary.BigEndian.PutUint16(packet[2:], 40)

	copy(packet[16:20], net.IPv4(172, 16, 0, 35).To4())
	binary.BigEndian.PutUint16(packet[22:24], 80)
	misses := 0
	tunnel.reportMiss = sync.OnceFunc(func() { misses++ })
	conn, err := tunnel.NewL3Conn()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for _, proto := range []byte{byte(zctcpip.TCP), byte(zctcpip.UDP), byte(zctcpip.ICMP), 99} {
		packet[9] = proto
		if n, err := conn.Write(packet); err != nil || n != len(packet) {
			t.Fatalf("protocol %d: wrote %d, err %v", proto, n, err)
		}
	}
	if misses != 1 {
		t.Fatalf("reported %d misses", misses)
	}
	conn.Close()
	if _, err := conn.Write(packet); err != net.ErrClosed {
		t.Fatalf("closed write: %v", err)
	}
}

func TestIsAuthTimeoutErr(t *testing.T) {
	err := fmt.Errorf("%w for 4:<client-ip>:<client-port>-<dns-server>:53", errL3TunnelAuthTimeout)
	if !isAuthTimeoutErr(err) {
		t.Fatal("expected wrapped l3 tunnel auth timeout to be recognized")
	}

	if isAuthTimeoutErr(nil) {
		t.Fatal("nil error must not be treated as auth timeout")
	}

	if isAuthTimeoutErr(fmt.Errorf("l3-tunnel auth timeout for unrelated text")) {
		t.Fatal("plain text error must not be treated as auth timeout")
	}
}
