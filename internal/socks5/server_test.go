package socks5

import (
	"context"
	"io"
	"net"
	"testing"
	"time"
)

func TestServerRelayAndShutdown(t *testing.T) {
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	go func() {
		for {
			c, err := target.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, listener, &net.Dialer{Timeout: time.Second}) }()
	d, _ := New("socks5h://"+listener.Addr().String(), time.Second)
	conn, err := d.DialContext(ctx, "tcp", target.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(time.Second))
	if _, err := conn.Write([]byte("hello through SOCKS5")); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 20)
	if _, err := io.ReadFull(conn, b); err != nil || string(b) != "hello through SOCKS5" {
		t.Fatalf("relay: %q %v", b, err)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server did not close active sessions")
	}
}

func TestListenerFailureClosesIdleClients(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- Serve(context.Background(), listener, &net.Dialer{}) }()
	c, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	// Complete negotiation so the server has definitely accepted this client,
	// then leave the request unfinished while its listener is closed externally.
	c.SetDeadline(time.Now().Add(time.Second))
	c.Write([]byte{5, 1, 0})
	b := make([]byte, 2)
	if _, err := io.ReadFull(c, b); err != nil {
		t.Fatal(err)
	}
	listener.Close()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("listener failure should be reported")
		}
	case <-time.After(time.Second):
		t.Fatal("idle client prevented shutdown")
	}
}
