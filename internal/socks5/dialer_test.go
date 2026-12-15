package socks5

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestInvalidConfig(t *testing.T) {
	for _, raw := range []string{"", "http://localhost:1080", "socks5://localhost", "socks5://localhost:0", "socks5://u@localhost:1080", "socks5://localhost:1080/path"} {
		if _, err := New(raw, time.Second); err == nil {
			t.Errorf("accepted %q", raw)
		}
	}
}
func TestCancellationDuringHandshake(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()
	d, _ := New("socks5h://"+ln.Addr().String(), time.Second*10)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := d.DialContext(ctx, "tcp", "vpn.invalid:443"); done <- err }()
	c := <-accepted
	defer c.Close()
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("canceled handshake succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("cancellation did not interrupt handshake")
	}
}
func TestNoDirectFallback(t *testing.T) {
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	proxy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := proxy.Addr().String()
	proxy.Close()
	d, _ := New("socks5h://"+address, time.Second)
	if c, err := d.DialContext(context.Background(), "tcp", target.Addr().String()); err == nil {
		c.Close()
		t.Fatal("unexpected direct fallback")
	}
	target.(*net.TCPListener).SetDeadline(time.Now().Add(50 * time.Millisecond))
	if c, err := target.Accept(); err == nil {
		c.Close()
		t.Fatal("destination was contacted directly")
	}
}
