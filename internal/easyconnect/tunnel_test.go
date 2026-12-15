package easyconnect

import (
	"bytes"
	"encoding/binary"
	"io"
	"testing"
)

type oneByteReader struct{ io.Reader }

func (r oneByteReader) Read(p []byte) (int, error) { return r.Reader.Read(p[:1]) }
func TestReadIPv4FragmentedAndCoalesced(t *testing.T) {
	packet := func(payload string) []byte {
		p := make([]byte, 20+len(payload))
		p[0] = 0x45
		binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
		copy(p[20:], payload)
		return p
	}
	a, b := packet("first"), packet("second")
	for _, fragmented := range []bool{false, true} {
		var r io.Reader = bytes.NewReader(append(append([]byte{}, a...), b...))
		if fragmented {
			r = oneByteReader{r}
		}
		for _, want := range [][]byte{a, b} {
			got, err := readIPv4(r)
			if err != nil || !bytes.Equal(got, want) {
				t.Fatalf("fragmented=%v: %x %v", fragmented, got, err)
			}
		}
		if _, err := readIPv4(r); err != io.EOF {
			t.Fatal(err)
		}
	}
}
func TestReadIPv4RejectsInvalidAndTruncated(t *testing.T) {
	for _, p := range [][]byte{make([]byte, 20), {0x45, 0, 0, 21, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, {0x4f, 0, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}} {
		if _, err := readIPv4(bytes.NewReader(p)); err == nil {
			t.Fatal("invalid packet accepted")
		}
	}
}

func TestChannelAckPreservesFollowingPacket(t *testing.T) {
	ack := make([]byte, 36)
	ack[0] = 1
	tail := []byte("next-ip-packet")
	r := bytes.NewReader(append(ack, tail...))
	if err := readChannelAck(oneByteReader{r}, 1); err != nil {
		t.Fatal(err)
	}
	remaining, _ := io.ReadAll(r)
	if !bytes.Equal(remaining, tail) {
		t.Fatal("handshake consumed following data")
	}
	if err := readChannelAck(bytes.NewReader(ack[:35]), 1); err == nil {
		t.Fatal("truncated acknowledgement accepted")
	}
}
