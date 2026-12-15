package client

import (
	"strings"
	"testing"
)

func TestProtocolSelection(t *testing.T) {
	for _, p := range []string{"easyconnect", "atrust", "topsec", "unknown"} {
		s := strings.Replace(minimalConfig, "protocol: easyconnect", "protocol: "+p, 1)
		c, e := loadConfig(writeConfig(t, s))
		if p == "unknown" {
			if e == nil {
				t.Fatal("unknown accepted")
			}
		} else if e != nil || c.Protocol != p {
			t.Fatalf("protocol %s: %v", p, e)
		}
	}
}
