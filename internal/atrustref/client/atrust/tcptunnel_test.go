package atrust

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"
)

type stalledTCPWriter struct {
	net.Conn
	started chan struct{}
}

func (w *stalledTCPWriter) Write(p []byte) (int, error) {
	select {
	case w.started <- struct{}{}:
	default:
	}
	return w.Conn.Write(p)
}

func TestTCPTunnelCloseInterruptsWrite(t *testing.T) {
	for _, tc := range []struct {
		name      string
		raw       bool
		halfClose bool
	}{
		{"raw", true, false},
		{"framed", false, false},
		{"close frame", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			local, peer := net.Pipe()
			defer peer.Close()
			w := &stalledTCPWriter{local, make(chan struct{}, 1)}
			conn := &tcpTunnelConn{tlsConn: w, raw: tc.raw, reuse: !tc.raw}
			written := make(chan error, 1)
			go func() {
				if tc.halfClose {
					written <- conn.CloseWrite()
					return
				}
				_, err := conn.Write([]byte("upload"))
				written <- err
			}()
			select {
			case <-w.started:
			case <-time.After(time.Second):
				t.Fatal("write never started")
			}
			closed := make(chan error, 2)
			for range 2 {
				go func() { closed <- conn.Close() }()
			}
			for range 2 {
				select {
				case err := <-closed:
					if err != nil {
						t.Fatal(err)
					}
				case <-time.After(time.Second):
					t.Fatal("Close blocked behind write")
				}
			}
			select {
			case err := <-written:
				if err == nil {
					t.Fatal("write succeeded without a reader")
				}
			case <-time.After(time.Second):
				t.Fatal("write still blocked after Close")
			}
		})
	}
}

func TestTCPTunnelCloseBoundsStalledCloseFrame(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		local, peer := net.Pipe()
		defer peer.Close()
		conn := &tcpTunnelConn{tlsConn: local, reuse: true}
		done := make(chan struct{})
		go func() {
			conn.Close()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("Close blocked sending close frame to an idle peer")
		}
	})
}

func TestTCPTunnelCloseWriteAllowsReply(t *testing.T) {
	local, peer := net.Pipe()
	defer peer.Close()
	local.SetDeadline(time.Now().Add(time.Second))
	conn := &tcpTunnelConn{tlsConn: local, reader: bufio.NewReader(local), reuse: true}
	received := make(chan []byte, 1)
	go func() {
		frame := make([]byte, 4)
		if _, err := io.ReadFull(peer, frame); err != nil {
			received <- nil
			return
		}
		peer.Write([]byte{1, 0, 0, 1, 'x'})
		extra, _ := io.ReadAll(peer)
		received <- append(frame, extra...)
	}()
	for range 2 {
		if err := conn.CloseWrite(); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := conn.Write([]byte("late")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("write after CloseWrite: %v", err)
	}
	var reply [1]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil || reply[0] != 'x' {
		t.Fatalf("reply after CloseWrite: %q, %v", reply, err)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	if got := <-received; !bytes.Equal(got, []byte{1, 1, 0, 0}) {
		t.Fatalf("expected one close frame, received %x", got)
	}
}
