package systemtun

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
)

func TestRouteEventsBounded(t *testing.T) {
	host := netip.MustParsePrefix("192.0.2.1/32")
	var r RouteEvents
	r.Record(RouteEvent{Prefix: host, Action: "reuse", Reason: "owned", Interface: "private.example"})
	r.Record(RouteEvent{Prefix: host, Action: "split", Reason: "private.example"})
	for i := range maxSkippedHosts {
		r.Record(RouteEvent{Prefix: netip.PrefixFrom(netip.AddrFrom4([4]byte{198, 51, 100, byte(i + 1)}), 32), Action: "skip", Reason: "other_tunnel"})
		for range 128 {
			r.Record(RouteEvent{Prefix: host, Action: "split", Reason: "already_exists"})
		}
	}
	failure := RouteEvent{Prefix: host, Action: "failed", Reason: "lookup_failed"}
	r.Record(failure)
	if r.Err != nil || len(r.Skipped) != maxSkippedHosts || len(r.Events) > maxSkippedHosts+256 || r.Events[len(r.Events)-1] != failure {
		t.Fatal("lost skipped hosts or final failure")
	}
	data, err := json.Marshal(r.Events)
	if err != nil || len(data) > 128<<10 || strings.Contains(string(data), "private.example") {
		t.Fatal("unsafe or oversized report")
	}
	var replay RouteEvents
	for _, event := range r.Events {
		replay.Record(event)
	}
	if replay.Err != nil || len(replay.Skipped) != maxSkippedHosts {
		t.Fatal("helper replay lost skips")
	}
	r.Record(RouteEvent{Prefix: host, Action: "skip", Reason: "other_tunnel"})
	if r.Err == nil {
		t.Fatal("silently dropped a skipped host")
	}
}
