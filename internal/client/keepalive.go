package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"uneasyconnect/internal/atrust"
	diag "uneasyconnect/internal/diagnostic"
	"uneasyconnect/internal/easyconnect"
)

type keepaliveTimer struct {
	ticks  <-chan time.Time
	cancel func()
}

// Schedule HTTP checks on the session loop, including checks after resume.
func newKeepaliveTimer(c vpnClient) keepaliveTimer {
	if _, ok := c.(*atrust.Client); ok && macSessionState != nil {
		ticks, stop := resumeTicks(macSessionState)
		return keepaliveTimer{ticks, stop}
	}
	t := time.NewTicker(time.Minute)
	return keepaliveTimer{t.C, t.Stop}
}

func (k *keepaliveTimer) stop() {
	if k.cancel != nil {
		k.cancel()
	}
	*k = keepaliveTimer{}
}

func (k *keepaliveTimer) check(ctx context.Context, c vpnClient, out io.Writer) error {
	start := time.Now()
	err := c.KeepAlive(ctx)
	elapsed := time.Since(start).Milliseconds()
	if errors.Is(err, easyconnect.ErrKeepAliveUnsupported) {
		// Leave tunnel error handling active. A new session gets a fresh timer.
		k.stop()
		diag.Printf(ctx, "keepalive elapsed_ms=%d result=unsupported status=404", elapsed)
		fmt.Fprintln(out, "EasyConnect HTTP session keepalive disabled (HTTP 404). VPN tunnel remains open.")
		return nil
	}
	diag.Printf(ctx, "keepalive elapsed_ms=%d result=%s", elapsed, diag.Result(err))
	if err == nil {
		fmt.Fprintln(out, "VPN session keepalive succeeded")
	}
	return err
}

var macSessionState func() (locked, known bool)

type resumeState struct {
	lastCheck time.Time
	lastPoll  time.Time
	locked    bool
}

func (s *resumeState) due(now time.Time, locked, known bool) bool {
	unlocked := s.locked && known && !locked
	if known {
		s.locked = locked
	}
	// On macOS monotonic time can stop while sleeping. Compare wall clocks
	// for the wake event, but keep the regular heartbeat on monotonic time.
	woke := now.Unix()-s.lastPoll.Unix() > 5
	s.lastPoll = now
	if unlocked || woke && !s.locked || now.Sub(s.lastCheck) >= time.Minute {
		s.lastCheck = now
		return true
	}
	return false
}

func resumeTicks(read func() (bool, bool)) (<-chan time.Time, func()) {
	out := make(chan time.Time, 1)
	stop := make(chan struct{})
	go func() {
		locked, _ := read()
		now := time.Now()
		state := resumeState{lastCheck: now, lastPoll: now, locked: locked}
		t := time.NewTicker(2 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				locked, known := read()
				now = time.Now()
				if state.due(now, locked, known) {
					select {
					case out <- now:
					default:
					}
				}
			}
		}
	}()
	return out, func() { close(stop) }
}
