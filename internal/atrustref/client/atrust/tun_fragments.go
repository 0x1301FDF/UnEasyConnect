package atrust

import (
	"encoding/binary"
	"sync"
	"time"

	"uneasyconnect/internal/atrustref/internal/zctcpip"
)

// A non-initial fragment contains no transport ports. Reassemble before
// selecting an application in either direction, scoped to this TUN or line.
type fragmentKey struct {
	addresses [8]byte
	protocol  byte
	id        uint16
}

type fragmentSet struct {
	expires         time.Time
	header          []byte
	data            []byte
	blocks          [128]uint64 // one bit per 8-byte fragment block
	received, total int
}

type fragments struct {
	mu   sync.Mutex
	sets map[fragmentKey]*fragmentSet
}

func (f *fragments) assemble(p zctcpip.IPv4Packet) zctcpip.IPv4Packet {
	if !p.Valid() || p[0]>>4 != 4 || p.HeaderLen() < 20 || int(p.TotalLen()) != len(p) {
		return nil
	}
	flags := binary.BigEndian.Uint16(p[6:])
	if flags&0x3fff == 0 {
		return p
	}
	offset := int(flags&0x1fff) * 8
	more := flags&0x2000 != 0
	data := p.Payload()
	end := offset + len(data)
	if flags&0xc000 != 0 || len(data) == 0 || more && len(data)%8 != 0 || end > 65535-20 {
		return nil
	}
	key := fragmentKey{[8]byte(p[12:20]), p.Protocol(), p.Identification()}
	f.mu.Lock()
	defer f.mu.Unlock()
	now := time.Now()
	if f.sets == nil {
		f.sets = make(map[fragmentKey]*fragmentSet)
	}
	for k, s := range f.sets {
		if !now.Before(s.expires) {
			delete(f.sets, k)
		}
	}
	s := f.sets[key]
	if s == nil {
		if len(f.sets) >= 64 {
			return nil
		}
		s = &fragmentSet{expires: now.Add(15 * time.Second)}
		f.sets[key] = s
	}
	if s.total != 0 && (!more || end >= s.total) || !more && end <= len(s.data) {
		delete(f.sets, key)
		return nil
	}
	// Discard the whole datagram on overlapping or inconsistent fragments.
	for block := offset / 8; block*8 < end; block++ {
		mask := uint64(1) << uint(block%64)
		if s.blocks[block/64]&mask != 0 {
			delete(f.sets, key)
			return nil
		}
		s.blocks[block/64] |= mask
	}
	if offset == 0 {
		s.header = append([]byte(nil), p[:p.HeaderLen()]...)
	}
	if !more {
		s.total = end
	}
	if end > len(s.data) {
		s.data = append(s.data, make([]byte, end-len(s.data))...)
	}
	copy(s.data[offset:], data)
	s.received += len(data)
	if s.received != s.total {
		return nil
	}
	delete(f.sets, key)
	if len(s.header)+s.total > 65535 {
		return nil
	}
	out := zctcpip.IPv4Packet(append(s.header, s.data...))
	out.SetTotalLength(uint16(len(out)))
	out[6], out[7] = 0, 0
	out.ResetChecksum()
	return out
}
