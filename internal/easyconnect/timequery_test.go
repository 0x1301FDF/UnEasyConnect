package easyconnect

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	diag "uneasyconnect/internal/diagnostic"
)

// Act as a gateway, echoing the clock sent on this specific request.
func queryReply(t *testing.T, peer net.Conn, session string, request, kind, seconds uint32, next string) {
	t.Helper()
	var req [28]byte
	if _, err := io.ReadFull(peer, req[:]); err != nil {
		t.Fatal(err)
	}
	if string(req[:4]) != "TIMQ" || binary.BigEndian.Uint32(req[4:8]) != request || string(req[12:]) != session {
		t.Fatal("unexpected query type or session")
	}
	var reply [60]byte
	copy(reply[:4], "ACKQ")
	binary.BigEndian.PutUint32(reply[4:8], kind)
	copy(reply[8:12], req[8:12])
	binary.BigEndian.PutUint32(reply[12:16], seconds)
	copy(reply[16:32], next)
	binary.BigEndian.PutUint64(reply[40:48], 1024)
	binary.BigEndian.PutUint64(reply[48:56], 2048)
	if _, err := peer.Write(reply[:]); err != nil {
		t.Fatal(err)
	}
}

func TestTimeQuerySwitch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const next = "fedcba9876543210"
		tun := &Tunnel{IP: netip.MustParseAddr("192.0.2.12"), sessionErrors: make(chan error, 1)}
		copy(tun.controlToken[32:], wireTestSession)
		defer tun.Close()
		var logs strings.Builder
		ctx := diag.Start(diag.WithSink(t.Context(), func(line string) { logs.WriteString(line) }), "easyconnect")
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		c := &Client{server: "vpn.example:443", timeout: time.Second, session: wireTestSession}
		syncs := 0
		c.http = &http.Client{Transport: smsTransport(func(req *http.Request) (*http.Response, error) {
			syncs++
			q := req.URL.Query()
			if req.Method != "GET" || req.URL.Path != "/por/timequery.csp" ||
				req.Header.Get("Cookie") != "TWFID="+next || q.Get("msg") != "logout" ||
				q.Get("oldsessid") != wireTestSession || q.Get("allocateVip") != tun.IP.String() ||
				q.Get("fluxup") != "1024" || q.Get("fluxdown") != "2048" {
				t.Error("invalid session switch request")
			}
			if syncs == 1 {
				return smsResponse("<Auth><ErrorCode>20014</ErrorCode><data>logout=done</data></Auth>"), nil
			}
			return smsResponse("LOGOUT=DONE\r\n"), nil
		})}
		client, peer := net.Pipe()
		defer peer.Close()
		done := make(chan error, 1)
		go func() {
			done <- c.runTimeQuery(ctx, tun, func(context.Context) (net.Conn, error) { return client, nil })
		}()
		start := time.Now()
		queryReply(t, peer, wireTestSession, 4, 5, 0, "")
		queryReply(t, peer, wireTestSession, 3, 1, 120, "")
		if time.Since(start) != 10*time.Second {
			t.Fatal("unexpected query interval")
		}
		queryReply(t, peer, wireTestSession, 3, 4, 0, next)
		queryReply(t, peer, next, 3, 2, 60, "")
		queryReply(t, peer, next, 3, 3, 0, "")
		if err := <-done; !errors.Is(err, ErrSessionTerminated) || tun.NeedsKeepAliveCheck() {
			t.Fatalf("gateway logout: %v", err)
		}
		token := tun.currentToken()
		if syncs != 2 || c.session != next || string(token[32:]) != next {
			t.Fatal("session not updated atomically for future channels")
		}
		for _, private := range []string{wireTestSession, next, "vpn.example", tun.IP.String(), "oldsessid", "fluxup"} {
			if strings.Contains(logs.String(), private) {
				t.Fatal("private query details in diagnostics")
			}
		}
		if !strings.Contains(logs.String(), "remaining_s=120") || !strings.Contains(logs.String(), "result=server_logout") {
			t.Fatal("missing session diagnostics")
		}
	})
}

func TestTimeQueryReconnectAndExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		c := &Client{timeout: 5 * time.Second, session: wireTestSession, anonymous: true}
		tun := &Tunnel{sessionErrors: make(chan error, 1)}
		first, a := net.Pipe()
		second, b := net.Pipe()
		defer a.Close()
		defer b.Close()
		dials := 0
		done := make(chan error, 1)
		go func() {
			done <- c.runTimeQuery(ctx, tun, func(ctx context.Context) (net.Conn, error) {
				dials++
				switch dials {
				case 1:
					return first, nil
				case 2:
					return nil, io.EOF
				case 3:
					return second, nil
				default:
					<-ctx.Done()
					return nil, ctx.Err()
				}
			})
		}()
		queryReply(t, a, wireTestSession, 4, 5, 0, "")
		queryReply(t, a, wireTestSession, 1, 1, 60, "")
		a.Close()
		queryReply(t, b, wireTestSession, 4, 5, 0, "")
		queryReply(t, b, wireTestSession, 1, 2, 8, "")
		start := time.Now()
		queryReply(t, b, wireTestSession, 1, 2, 6, "")
		if time.Since(start) != 4*time.Second {
			t.Fatal("no early refresh for short lifetime")
		}
		b.Close()
		if err := <-done; !errors.Is(err, ErrSessionExpired) || time.Since(start) != 10*time.Second ||
			dials != 4 || tun.NeedsKeepAliveCheck() {
			t.Fatalf("wrong lifetime across reconnects: %v, dials=%d, elapsed=%v", err, dials, time.Since(start))
		}
	})
}

func TestTimeQueryUnsupportedHandshake(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := &Client{timeout: time.Second, session: wireTestSession}
		tun := &Tunnel{sessionErrors: make(chan error, 1)}
		if tun.NeedsKeepAliveCheck() {
			t.Fatal("duplicate HTTP timer before first query")
		}
		client, peer := net.Pipe()
		defer peer.Close()
		done := make(chan error, 1)
		dials := 0
		go func() {
			done <- c.runTimeQuery(t.Context(), tun, func(context.Context) (net.Conn, error) {
				dials++
				return client, nil
			})
		}()
		queryReply(t, peer, wireTestSession, 4, 99, 0, "")
		if err := <-done; err != nil || dials != 1 || !tun.NeedsKeepAliveCheck() {
			t.Fatalf("missing fallback: %v, dials=%d", err, dials)
		}
	})
}

func TestTimeQueryCancel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		c := &Client{timeout: time.Minute, session: wireTestSession}
		tun := &Tunnel{sessionErrors: make(chan error, 1)}
		client, peer := net.Pipe()
		defer peer.Close()
		start := time.Now()
		done := make(chan error, 1)
		go func() {
			done <- c.runTimeQuery(ctx, tun, func(context.Context) (net.Conn, error) { return client, nil })
		}()
		if _, err := io.CopyN(io.Discard, peer, 28); err != nil {
			t.Fatal(err)
		}
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) || tun.NeedsKeepAliveCheck() || time.Since(start) != 0 {
			t.Fatalf("cancel blocked in handshake: %v", err)
		}
	})
}

func TestTimeQueryUnconfirmedSwitch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		requests := 0
		c := &Client{server: "vpn.example", session: wireTestSession, timeout: time.Second}
		c.http = &http.Client{Transport: smsTransport(func(req *http.Request) (*http.Response, error) {
			requests++
			return smsResponse("<html>LOGOUT=DONE</html>"), nil
		})}
		tun := &Tunnel{IP: netip.MustParseAddr("192.0.2.12")}
		for _, next := range []string{"bad", wireTestSession, "fedcba9876543210"} {
			err := c.syncSession(t.Context(), tun, &timeQueryState{}, next)
			if !errors.Is(err, errSessionSync) {
				t.Fatal("accepted unconfirmed session")
			}
		}
		if requests != 3 || !sessionSyncConfirmed([]byte("<Auth><data>logout=done</data></Auth>")) {
			t.Fatalf("unexpected confirmation handling, requests=%d", requests)
		}
	})
}

type unavailableQueryDialer struct{ calls int }

func (d *unavailableQueryDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	d.calls++
	return nil, io.EOF
}

func TestTimeQueryTunnelSurvivesHTTP404(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dialer := &unavailableQueryDialer{}
		c := &Client{server: "vpn.example", session: wireTestSession, timeout: time.Second, dialer: dialer}
		c.http = &http.Client{Transport: smsTransport(func(req *http.Request) (*http.Response, error) {
			if req.URL.Path != "/por/update_session.csp" {
				t.Error("unexpected HTTP request")
			}
			resp := smsResponse("not found")
			resp.StatusCode = http.StatusNotFound
			return resp, nil
		})}
		defer c.Close()
		tun := heartbeatTestTunnel()
		tun.ctx, tun.cancel = context.WithCancel(t.Context())
		var control, data net.Conn
		tun.control, control = net.Pipe()
		tun.tx, data = net.Pipe()
		defer control.Close()
		defer data.Close()
		defer tun.Close()
		start := time.Now()
		c.StartKeepAlive(tun)
		c.StartKeepAlive(tun) // Starting twice must not install duplicate timers.
		for i := 1; i <= 6; i++ {
			var cmd [64]byte
			if _, err := io.ReadFull(control, cmd[:]); err != nil || binary.LittleEndian.Uint32(cmd[:4]) != 3 {
				t.Fatalf("missing command heartbeat %d: %v", i, err)
			}
			if _, err := control.Write(testControlFrame(15)); err != nil {
				t.Fatal(err)
			}
			if p, err := readIPv4(data); err != nil || !bytes.Equal(p, tun.dataHeartbeatPacket()) {
				t.Fatalf("missing data heartbeat %d: %v", i, err)
			}
			if time.Since(start) != time.Duration(i)*30*time.Second {
				t.Fatal("unexpected tunnel heartbeat schedule")
			}
			if i == 2 {
				if !tun.NeedsKeepAliveCheck() || !errors.Is(c.KeepAlive(t.Context()), ErrKeepAliveUnsupported) {
					t.Fatal("expected HTTP fallback and a non-fatal 404 at one minute")
				}
			}
			select {
			case err := <-tun.SessionErrors():
				t.Fatalf("tunnel stopped before gateway logout: %v", err)
			default:
			}
		}
		if _, err := control.Write(testControlFrame(14)); err != nil {
			t.Fatal(err)
		}
		if err := <-tun.SessionErrors(); !errors.Is(err, ErrSessionTerminated) || !tun.SessionTerminated() {
			t.Fatal("failed to act on server logout after HTTP fallback")
		}
		tun.Close()
		if dialer.calls != 5 {
			t.Fatal("unexpected query retries")
		}
	})
}
