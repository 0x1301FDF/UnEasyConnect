package client

import (
	"time"

	"uneasyconnect/internal/atrust"
)

// Keep all gateway I/O on the session loop, including checks after resume.
func keepaliveTicks(c vpnClient) (<-chan time.Time, func()) {
	if _, ok := c.(*atrust.Client); ok && macSessionState != nil {
		return resumeTicks(macSessionState)
	}
	t := time.NewTicker(time.Minute)
	return t.C, t.Stop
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
