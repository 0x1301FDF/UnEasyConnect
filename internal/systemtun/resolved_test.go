package systemtun

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestResolvedMappings(t *testing.T) {
	dns := []netip.Addr{netip.MustParseAddr("10.0.0.53")}
	for _, tc := range []struct {
		name string
		p    Plan
		want string
	}{
		{"mapping only", Plan{}, "~app.example"},
		{"default DNS", Plan{DNS: dns}, "~. ~app.example"},
		{"split DNS", Plan{DNS: dns, Domains: []string{"example", "app.example"}}, "~app.example ~example"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls []string
			cleanup, err := installResolved("uec1", netip.MustParseAddrPort("127.0.0.1:12345"), []string{"app.example"}, tc.p, func(cmd string, args ...string) error {
				calls = append(calls, cmd+" "+strings.Join(args, " "))
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := cleanup(); err != nil {
				t.Fatal(err)
			}
			want := []string{"resolvectl default-route uec1 no", "resolvectl domain uec1 " + tc.want, "resolvectl dns uec1 127.0.0.1:12345", "resolvectl revert uec1"}
			if !slices.Equal(calls, want) {
				t.Fatalf("got %q, want %q", calls, want)
			}
		})
	}
}

func TestResolvedRollback(t *testing.T) {
	for fail := 1; fail <= 3; fail++ {
		var calls []string
		rejected := errors.New("rejected")
		cleanup, err := installResolved("uec0", netip.MustParseAddrPort("127.0.0.1:12345"), []string{"app.example"}, Plan{}, func(_ string, args ...string) error {
			calls = append(calls, args[0])
			if len(calls) == fail {
				return rejected
			}
			return nil
		})
		if cleanup != nil || !errors.Is(err, rejected) || len(calls) != fail+1 || calls[fail] != "revert" {
			t.Fatalf("step %d: %v %v", fail, calls, err)
		}
	}
}
