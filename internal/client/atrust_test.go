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

func TestATrustDeviceConfig(t *testing.T) {
	data := strings.Replace(minimalConfig, "protocol: easyconnect", "protocol: atrust\n  atrust: {device_id: 'bad'}", 1)
	if _, err := loadConfig(writeConfig(t, data)); err == nil || !strings.Contains(err.Error(), "device_id") {
		t.Fatal("unexpected validation", err)
	}
}
