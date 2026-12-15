package socks5

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"time"
)

func udpDestination(p []byte) (string, []byte, []byte, error) {
	if len(p) < 4 || p[0] != 0 || p[1] != 0 || p[2] != 0 {
		return "", nil, nil, errors.New("invalid or fragmented SOCKS UDP packet")
	}
	i := 4
	var host string
	switch p[3] {
	case 1:
		if len(p) < i+4 {
			return "", nil, nil, io.ErrUnexpectedEOF
		}
		host = net.IP(p[i : i+4]).String()
		i += 4
	case 3:
		if len(p) <= i {
			return "", nil, nil, io.ErrUnexpectedEOF
		}
		n := int(p[i])
		i++
		if n == 0 || len(p) < i+n {
			return "", nil, nil, io.ErrUnexpectedEOF
		}
		host = string(p[i : i+n])
		i += n
	default:
		return "", nil, nil, errors.New("unsupported UDP address")
	}
	if len(p) < i+2 {
		return "", nil, nil, io.ErrUnexpectedEOF
	}
	port := binary.BigEndian.Uint16(p[i : i+2])
	if port == 0 {
		return "", nil, nil, errors.New("zero UDP port")
	}
	i += 2
	return net.JoinHostPort(host, strconv.Itoa(int(port))), p[:i], p[i:], nil
}
func serveUDP(ctx context.Context, c net.Conn, d ContextDialer, host string, requested uint16) {
	peer, ok := c.RemoteAddr().(*net.TCPAddr)
	if !ok {
		return
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsUnspecified() && !ip.Equal(peer.IP) {
		return
	}
	local := c.LocalAddr().(*net.TCPAddr)
	relay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: local.IP})
	if err != nil {
		return
	}
	defer relay.Close()
	addr := relay.LocalAddr().(*net.UDPAddr)
	ip := addr.IP.To4()
	reply := []byte{5, 0, 0, 1, ip[0], ip[1], ip[2], ip[3], 0, 0}
	binary.BigEndian.PutUint16(reply[8:], uint16(addr.Port))
	if write(c, reply) != nil {
		return
	}
	c.SetDeadline(time.Time{})
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { relay.Close(); c.Close() })
	defer stop()
	var wg sync.WaitGroup
	var mu sync.Mutex
	flows := map[string]net.Conn{}
	defer func() {
		cancel()
		mu.Lock()
		for _, f := range flows {
			f.Close()
		}
		mu.Unlock()
		wg.Wait()
	}()
	wg.Add(1)
	go func() { defer wg.Done(); io.Copy(io.Discard, c); cancel() }()
	var endpoint *net.UDPAddr
	buf := make([]byte, 65535)
	for {
		n, src, err := relay.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if !src.IP.Equal(peer.IP) || requested != 0 && src.Port != int(requested) {
			continue
		}
		if endpoint != nil && (src.Port != endpoint.Port || !src.IP.Equal(endpoint.IP)) {
			continue
		}
		address, header, payload, err := udpDestination(buf[:n])
		if err != nil {
			continue
		}
		if endpoint == nil {
			endpoint = src
		}
		mu.Lock()
		flow := flows[address]
		count := len(flows)
		mu.Unlock()
		if flow == nil {
			if count >= 128 {
				continue
			}
			dialCtx, done := context.WithTimeout(ctx, 10*time.Second)
			flow, err = d.DialContext(dialCtx, "udp4", address)
			done()
			if err != nil {
				continue
			}
			mu.Lock()
			flows[address] = flow
			mu.Unlock()
			wg.Add(1)
			go func(key string, f net.Conn, h []byte, dest *net.UDPAddr) {
				defer wg.Done()
				defer f.Close()
				defer func() { mu.Lock(); delete(flows, key); mu.Unlock() }()
				b := make([]byte, 65507)
				for {
					f.SetReadDeadline(time.Now().Add(60 * time.Second))
					n, e := f.Read(b)
					if e != nil {
						return
					}
					p := append(append([]byte{}, h...), b[:n]...)
					if _, e = relay.WriteToUDP(p, dest); e != nil {
						return
					}
				}
			}(address, flow, append([]byte{}, header...), endpoint)
		}
		flow.SetWriteDeadline(time.Now().Add(10 * time.Second))
		if _, err = flow.Write(payload); err != nil {
			flow.Close()
		}
	}
}
