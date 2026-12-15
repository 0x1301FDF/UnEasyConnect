package topsec

import (
	"errors"
	"strings"
	"testing"
)

func TestTunnelErrors(t *testing.T) {
	for _, code := range []string{`39`, `"39"`} {
		e := validateTunnelLoginAck(Frame{Version: 1, Type: 8, Payload: []byte(`{"req_packet":` + code + `,"session_id":"private-session"}`)})
		var te *TunnelError
		if !errors.As(e, &te) || te.Code != -439 || strings.Contains(e.Error(), "private-session") {
			t.Fatal(e)
		}
	}
	for _, f := range []Frame{{Version: 1, Type: 8, Payload: []byte(`{}`)}, {Version: 1, Type: 8, Payload: []byte(`{"req_packet":null}`)}, {Version: 1, Type: 9}, {Version: 2, Type: 2}, {Version: 1, Type: 2, Return: 1}} {
		if e := validateTunnelLoginAck(f); e == nil {
			t.Fatal("accepted invalid response")
		}
	}
	for _, typ := range []uint32{2, 4} {
		if e := validateTunnelLoginAck(Frame{Version: 1, Type: typ}); e != nil {
			t.Fatal(e)
		}
	}
}
