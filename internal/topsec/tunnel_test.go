package topsec

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func testIPv4() []byte {
	b := make([]byte, 24)
	b[0] = 0x45
	binary.BigEndian.PutUint16(b[2:4], 24)
	b[8] = 64
	b[9] = 17
	return b
}
func TestPacketConnReadCoalescedFrames(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	p := &packetConn{conn: a, timeout: time.Second}
	defer p.Close()
	a.SetReadDeadline(time.Now().Add(time.Second))
	control, _ := (Frame{Type: 9, Version: 1}).MarshalBinary()
	ip := testIPv4()
	data, _ := (Frame{Type: 15, Version: 0, Payload: ip}).MarshalBinary()
	go func() { writeAll(b, append(control, data...)) }()
	out := make([]byte, 65535)
	n, err := p.Read(out)
	if err != nil || n != len(ip) {
		t.Fatalf("read %d: %v", n, err)
	}
}
func TestPacketConnRejectsBadPacketAndUnblocksOnClose(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	p := &packetConn{conn: a, timeout: time.Second}
	if _, err := p.Write([]byte{0x45}); err == nil {
		t.Fatal("accepted truncated IP")
	}
	done := make(chan error, 1)
	go func() { _, err := p.Read(make([]byte, 100)); done <- err }()
	p.Close()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("close did not fail read")
		}
	case <-time.After(time.Second):
		t.Fatal("read leaked after close")
	}
}
func TestPacketConnWireAndShortBuffer(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	p := &packetConn{conn: a, timeout: time.Second}
	defer p.Close()
	b.SetDeadline(time.Now().Add(time.Second))
	ip := testIPv4()
	done := make(chan error, 1)
	go func() { _, err := p.Write(ip); done <- err }()
	f, err := ReadFrame(b)
	if err != nil {
		t.Fatal(err)
	}
	if f.Type != 15 || f.Version != 1 || len(f.Payload) != len(ip) {
		t.Fatal("wrong data frame")
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	go func() { raw, _ := f.MarshalBinary(); writeAll(b, raw) }()
	if _, err = p.Read(make([]byte, 10)); !errors.Is(err, io.ErrShortBuffer) {
		t.Fatal("missing short buffer error")
	}
}

func TestTunnelCompatibilityErrors(t *testing.T) {
	for data, want := range map[string]string{
		`{}`: "ngvone",
		`{"user_param":{"vpn_version":"ngvone","sm_priority":"secret-value"}}`:        "SM4",
		`{"user_param":{"vpn_version":"ngvone","sm_priority":"SM4","compress":"on"}}`: "压缩",
	} {
		c := &Client{session: "test", dataEndpoint: "example.invalid", loginInfo: []byte(data)}
		if _, err := c.OpenTunnel(t.Context()); err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "secret-value") {
			t.Fatal(err)
		}
	}
}
