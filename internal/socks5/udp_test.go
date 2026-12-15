package socks5

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

func TestUDPAssociateRoundTrip(t *testing.T) {
	echo, e := net.ListenPacket("udp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer echo.Close()
	go func() {
		b := make([]byte, 2048)
		for {
			n, a, e := echo.ReadFrom(b)
			if e != nil {
				return
			}
			echo.WriteTo(b[:n], a)
		}
	}()
	ln, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, ln, &net.Dialer{}) }()
	c, e := net.Dial("tcp", ln.Addr().String())
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	c.Write([]byte{5, 1, 0})
	b := make([]byte, 2)
	if _, e = io.ReadFull(c, b); e != nil {
		t.Fatal(e)
	}
	c.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	reply := make([]byte, 10)
	if _, e = io.ReadFull(c, reply); e != nil {
		t.Fatal(e)
	}
	if reply[1] != 0 {
		t.Fatal(reply)
	}
	relay := &net.UDPAddr{IP: net.IP(reply[4:8]), Port: int(binary.BigEndian.Uint16(reply[8:10]))}
	u, e := net.DialUDP("udp4", nil, relay)
	if e != nil {
		t.Fatal(e)
	}
	defer u.Close()
	u.SetDeadline(time.Now().Add(3 * time.Second))
	packet := []byte{0, 0, 0, 1, 127, 0, 0, 1, 0, 0}
	binary.BigEndian.PutUint16(packet[8:10], uint16(echo.LocalAddr().(*net.UDPAddr).Port))
	packet = append(packet, []byte("hello")...)
	u.Write(packet)
	buf := make([]byte, 2048)
	n, e := u.Read(buf)
	if e != nil {
		t.Fatal(e)
	}
	_, _, payload, e := udpDestination(buf[:n])
	if e != nil || string(payload) != "hello" {
		t.Fatalf("UDP response %q %v", payload, e)
	}
	c.Close()
	cancel()
	select {
	case e := <-done:
		if e != nil {
			t.Fatal(e)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("association did not close")
	}
}
func TestUDPFragmentRejected(t *testing.T) {
	if _, _, _, e := udpDestination([]byte{0, 0, 1, 1, 127, 0, 0, 1, 0, 53}); e == nil {
		t.Fatal("fragment accepted")
	}
}
