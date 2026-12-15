package topsec

import (
	"encoding/binary"
	"errors"
	"io"
)

const (
	HeaderSize = 16
	// AdjustAndCheckExchangePacketHeader rejects larger payloads.
	MaxPayload            = 0x3f790
	CompressedFlag uint32 = 0x10
)

// Frame is the exchange envelope, not a decoded IP packet. Preserve all bits
// until the version-specific message semantics have been verified.
type Frame struct {
	Return, Type, Version uint32
	Payload               []byte
}

func (f Frame) Compressed() bool { return f.Type&CompressedFlag != 0 }
func (f Frame) MarshalBinary() ([]byte, error) {
	if len(f.Payload) > MaxPayload {
		return nil, errors.New("TopSAP frame payload too large")
	}
	b := make([]byte, HeaderSize+len(f.Payload))
	binary.BigEndian.PutUint32(b, f.Return)
	binary.BigEndian.PutUint32(b[4:], f.Type)
	binary.BigEndian.PutUint32(b[8:], uint32(len(f.Payload)))
	binary.BigEndian.PutUint32(b[12:], f.Version)
	copy(b[16:], f.Payload)
	return b, nil
}

// ReadFrame tolerates transport fragmentation and leaves coalesced frames for
// the next call. Compressed payloads remain opaque; never pass them to TUN.
func ReadFrame(r io.Reader) (Frame, error) {
	var f Frame
	var h [HeaderSize]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return f, err
	}
	n := binary.BigEndian.Uint32(h[8:])
	if n > MaxPayload {
		return f, errors.New("TopSAP frame payload too large")
	}
	f.Return = binary.BigEndian.Uint32(h[:])
	f.Type = binary.BigEndian.Uint32(h[4:])
	f.Version = binary.BigEndian.Uint32(h[12:])
	f.Payload = make([]byte, int(n))
	_, err := io.ReadFull(r, f.Payload)
	return f, err
}
