package topsec

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
)

func TestTunnelLoginLayouts(t *testing.T) {
	for _, extended := range []bool{false, true} {
		for _, sm4 := range []bool{false, true} {
			ip6 := ""
			size, off, ver := 264, 8, uint32(3)
			if extended {
				ip6 = "2001:db8::1"
				size, off, ver = 328, 72, 4
			}
			f, e := tunnelLoginFrame("session", 0x01020304, ip6, extended, sm4)
			if e != nil {
				t.Fatal(e)
			}
			wire, e := f.MarshalBinary()
			if e != nil {
				t.Fatal(e)
			}
			typ := uint32(3)
			if sm4 {
				typ = 1
			}
			if len(wire) != 16+size || binary.BigEndian.Uint32(wire[4:]) != typ || binary.BigEndian.Uint32(wire[8:]) != uint32(size) || binary.BigEndian.Uint32(wire[12:]) != 1 {
				t.Fatal("wrong envelope")
			}
			p := wire[16:]
			if binary.BigEndian.Uint32(p) != ver || !bytes.Equal(p[4:8], []byte{1, 2, 3, 4}) || string(p[off:off+7]) != "session" || !bytes.Equal(p[off+7:], make([]byte, 249)) {
				t.Fatal("wrong payload")
			}
			if extended && string(p[8:8+len(ip6)]) != ip6 {
				t.Fatal("missing IPv6")
			}
		}
	}
	for _, s := range []string{"", strings.Repeat("x", 256), "x\x00y"} {
		if _, e := tunnelLoginFrame(s, 0, "", false, false); e == nil {
			t.Fatal("accepted invalid session")
		}
	}
}
