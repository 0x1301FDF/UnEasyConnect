package topsec

import (
	"encoding/binary"
	"errors"
	"strings"
)

// tunnelLoginFrame encodes the two layouts recovered from NetAccessDefine.h.
// Selection must come from negotiated capabilities, not the TLS cipher name.
// virtualIP is the native host-order field; initial allocation requests use 0.
func tunnelLoginFrame(session string, virtualIP uint32, ipv6 string, extended, useSM4 bool) (Frame, error) {
	if session == "" || len(session) > 255 || strings.ContainsAny(session, "\x00\r\n") {
		return Frame{}, errors.New("invalid TopSAP tunnel session")
	}
	if (!extended && ipv6 != "") || len(ipv6) > 63 || strings.ContainsAny(ipv6, "\x00\r\n") {
		return Frame{}, errors.New("invalid TopSAP tunnel IPv6 field")
	}
	size, version, offset := 0x108, uint32(3), 8
	if extended {
		size, version, offset = 0x148, 4, 0x48
	}
	p := make([]byte, size)
	binary.BigEndian.PutUint32(p, version)
	binary.BigEndian.PutUint32(p[4:], virtualIP)
	if extended {
		copy(p[8:72], ipv6)
	}
	copy(p[offset:], session)
	typ := uint32(3)
	if useSM4 {
		typ = 1
	}
	return Frame{Type: typ, Version: 1, Payload: p}, nil
}
