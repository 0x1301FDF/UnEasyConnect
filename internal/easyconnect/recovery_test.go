package easyconnect

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
)

func TestWriteRecoveryDoesNotReplayPacket(t *testing.T) {
	old, peer := net.Pipe()
	old.Close()
	peer.Close()
	replacement, remote := net.Pipe()
	defer remote.Close()
	ctx, cancel := context.WithCancel(context.Background())
	tunnel := &Tunnel{tx: old, ctx: ctx, cancel: cancel}
	defer tunnel.Close()
	var calls atomic.Int32
	tunnel.reopen = func(context.Context, byte) (net.Conn, error) { calls.Add(1); return replacement, nil }
	packet := make([]byte, 20)
	packet[0] = 0x45
	packet[3] = 20
	if err := tunnel.WritePacket(packet); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 1 {
		t.Fatal("not reconnected")
	}
	done := make(chan error, 1)
	go func() { b := make([]byte, 20); _, err := io.ReadFull(remote, b); done <- err }()
	if err := tunnel.WritePacket(packet); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
func TestServerRejectionStopsRetry(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	ctx, cancel := context.WithCancel(context.Background())
	x := &Tunnel{tx: a, ctx: ctx, cancel: cancel}
	defer x.Close()
	calls := 0
	x.reopen = func(context.Context, byte) (net.Conn, error) { calls++; return nil, &ChannelRejectedError{Code: 8} }
	err := x.recoverChannel(5, io.ErrClosedPipe)
	var rejected *ChannelRejectedError
	if !errors.As(err, &rejected) || rejected.Code != 8 {
		t.Fatalf("server rejection hidden: %v", err)
	}
	if !strings.Contains(err.Error(), "full re-authentication required") {
		t.Fatalf("missing re-authentication guidance: %v", err)
	}
	if calls != 1 {
		t.Fatal("retried rejected session")
	}
}
func TestCloseCancelsRecovery(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	ctx, cancel := context.WithCancel(context.Background())
	x := &Tunnel{tx: a, ctx: ctx, cancel: cancel}
	x.reopen = func(context.Context, byte) (net.Conn, error) { t.Error("reopen after close"); return nil, io.EOF }
	x.Close()
	if err := x.recoverChannel(5, io.EOF); !errors.Is(err, net.ErrClosed) {
		t.Fatal(err)
	}
}
