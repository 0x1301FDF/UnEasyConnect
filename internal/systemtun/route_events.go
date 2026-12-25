package systemtun

import (
	"errors"
	"net/netip"
	"slices"
)

// RouteEvents bounds the synchronous setup report both locally and across
// the helper control stream. Skips change the effective plan and must never
// be sampled away, even if many networks were split before the conflict.
type RouteEvents struct {
	Events  []RouteEvent
	Skipped map[netip.Addr]bool
	Err     error
}

func (r *RouteEvents) Record(e RouteEvent) {
	// Interface names may be user-defined. Keep the event even if we cannot
	// safely include the device name in a diagnostic or helper response.
	if len(e.Interface) > 64 || !systemInterface.MatchString(e.Interface) {
		e.Interface = ""
	}
	if e.Action == "skip" {
		ip := e.Prefix.Addr()
		if e.Diagnostic() == "" || e.Prefix.Bits() != 32 || e.Guarded || e.DNS || e.Reason != "other_tunnel" ||
			(e.Source != "" && e.Source != "tunnel") || len(r.Skipped) >= maxSkippedHosts || r.Skipped[ip] {
			r.Err = errors.New("无效的 TUN 路由跳过记录")
			return
		}
		if r.Skipped == nil {
			r.Skipped = make(map[netip.Addr]bool)
		}
		r.Skipped[ip] = true
	} else if e.Diagnostic() == "" {
		return
	} else if len(r.Events)-len(r.Skipped) >= 256 {
		if e.Action != "failed" {
			return
		}
		// Make room for the final failure without losing a skipped host.
		i := slices.IndexFunc(r.Events, func(v RouteEvent) bool { return v.Action != "skip" })
		r.Events = slices.Delete(r.Events, i, i+1)
	}
	r.Events = append(r.Events, e)
}
