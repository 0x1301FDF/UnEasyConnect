//go:build darwin || linux

package elevate

import (
	"context"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestUnixPeer(t *testing.T) {
	l, cleanup, err := listen()
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	path := l.Addr().String()
	client, err := dialParent(path, os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	peer, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	if err = verifyHelper(t.Context(), peer, nil); (err == nil) != privileged() {
		t.Fatal("unexpected peer credentials", err)
	}
	if c, err := dialParent(path, os.Getpid()+1); err == nil {
		c.Close()
		t.Fatal("accepted wrong PID")
	}
	cleanup()
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("temporary socket remains")
	}
}

// Only run on an isolated integration host with passwordless sudo. Exercise
// real peer credentials, the helper entrypoint and actual TUN configuration.
func TestTemporaryTUNIntegration(t *testing.T) {
	exe := os.Getenv("UEC_TEST_DESKTOP_BINARY")
	if exe == "" {
		t.Skip("opt-in isolated host only")
	}
	if privileged() {
		t.Fatal("GUI side must be a regular user")
	}
	for _, crash := range []bool{false, true} {
		pool := Pool{launch: func(ctx context.Context) (net.Conn, error) {
			return launchWith(ctx, func(_ context.Context, _, path, pid string, _ chan<- uint32) error {
				cmd := exec.Command("sudo", "-n", "--", exe, helperFlag, path, pid)
				cmd.Stderr = os.Stderr
				return cmd.Run()
			})
		}}
		open, release, err := pool.Acquire(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer release()
		tunnel, peer := testTransport()
		defer peer.Close()
		link, err := open(netip.MustParseAddr("192.0.2.2"), tunnel, testPlan())
		if err != nil {
			t.Fatal(err)
		}
		name := link.InterfaceName()
		t.Log("created", name)
		if _, err = net.InterfaceByName(name); err != nil {
			t.Fatal(err)
		}
		if err = link.AddRoute(netip.MustParseAddr("203.0.113.6")); err != nil {
			t.Fatal(err)
		}
		unmap, err := link.MapDNS(netip.MustParseAddrPort("127.0.0.1:5555"))
		if err != nil {
			t.Fatal(err)
		}
		for _, dst := range []string{"198.51.100.8:9999", "203.0.113.6:9999"} {
			conn, e := net.Dial("udp4", dst)
			if e != nil {
				t.Fatal(e)
			}
			_, e = conn.Write([]byte("test"))
			conn.Close()
			if e != nil {
				t.Fatal(e)
			}
			b, e := peer.ReadPacket()
			if e != nil || len(b) < 32 || string(b[len(b)-4:]) != "test" {
				t.Fatalf("TUN received %x %v", b, e)
			}
		}
		if crash {
			release()
			link.Close()
		} else {
			if err = unmap(); err != nil {
				t.Fatal(err)
			}
			if err = link.Close(); err != nil {
				t.Fatal(err)
			}
			release()
		}
		deadline := time.Now().Add(8 * time.Second)
		for {
			if _, err = net.InterfaceByName(name); err != nil {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("leaked", name)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
}

// TestDesktopAuthorization exercises the real system dialog without opening a
// network interface. Set UEC_DIALOG_BINARY to an absolute desktop binary path
// and UEC_DIALOG_EXPECT to "cancel" or "approve" for a manual integration run.
func TestDesktopAuthorization(t *testing.T) {
	exe := os.Getenv("UEC_DIALOG_BINARY")
	if exe == "" {
		t.Skip("requires an interactive desktop session")
	}
	want := os.Getenv("UEC_DIALOG_EXPECT")
	if privileged() || (want != "cancel" && want != "approve") {
		t.Fatal("run as a standard user with UEC_DIALOG_EXPECT=cancel or approve")
	}
	exit := make(chan error, 1)
	conn, err := launchWith(t.Context(), func(ctx context.Context, _, path, pid string, launched chan<- uint32) error {
		err := authorize(ctx, exe, path, pid, launched)
		exit <- err
		return err
	})
	if err != nil {
		if (err == ErrCanceled || err == errDenied) && want == "cancel" {
			t.Log(err)
			return
		}
		t.Fatal(err)
	}
	pid, uid, peerErr := credentials(conn)
	conn.Close()
	if peerErr != nil || pid <= 0 || uid != 0 {
		t.Fatalf("unexpected peer: pid=%d uid=%d err=%v", pid, uid, peerErr)
	}
	deadline := time.Now().Add(5 * time.Second)
	for unix.Kill(pid, 0) != unix.ESRCH {
		if time.Now().After(deadline) {
			t.Fatalf("helper %d did not exit", pid)
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Logf("verified root helper %d exited", pid)
	if want != "approve" {
		t.Fatal("expected authorization to be canceled")
	}
	select {
	case err := <-exit:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("temporary helper did not exit after disconnect")
	}
}
