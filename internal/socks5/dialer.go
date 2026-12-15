// Package socks5 implements a proxy-only TCP dialer. Destination names are
// sent unchanged to the proxy; there is deliberately no direct fallback.
package socks5

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"time"
)

type Dialer struct {
	Underlay                    *net.Dialer
	address, username, password string
	timeout                     time.Duration
}

func New(raw string, timeout time.Duration) (*Dialer, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, errors.New("invalid SOCKS5 URL")
	}
	if (u.Scheme != "socks5" && u.Scheme != "socks5h") || u.Hostname() == "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("proxy must be socks5://[user:password@]host:port")
	}
	p, err := strconv.Atoi(u.Port())
	if err != nil || p < 1 || p > 65535 {
		return nil, errors.New("invalid proxy port")
	}
	d := &Dialer{address: u.Host, timeout: timeout}
	if u.User != nil {
		d.username = u.User.Username()
		d.password, _ = u.User.Password()
		if len(d.username) == 0 || len(d.username) > 255 || len(d.password) == 0 || len(d.password) > 255 {
			return nil, errors.New("proxy credentials must each contain 1–255 bytes")
		}
	}
	if timeout <= 0 {
		return nil, errors.New("timeout must be positive")
	}
	return d, nil
}

func (d *Dialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if network != "tcp" {
		return nil, errors.New("SOCKS5 dialer supports tcp only")
	}
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return nil, errors.New("invalid destination address")
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 || host == "" {
		return nil, errors.New("invalid destination host or port")
	}
	request := []byte{5, 1, 0}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			request = append(request, 1)
			request = append(request, ip4...)
		} else {
			request = append(request, 4)
			request = append(request, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			return nil, errors.New("destination hostname too long")
		}
		request = append(request, 3, byte(len(host)))
		request = append(request, host...)
	}
	request = binary.BigEndian.AppendUint16(request, uint16(port))
	ctx, cancel := context.WithTimeout(ctx, d.timeout)
	defer cancel()
	dialer := d.Underlay
	if dialer == nil {
		dialer = &net.Dialer{}
	}
	conn, err := dialer.DialContext(ctx, "tcp", d.address)
	if err != nil {
		return nil, fmt.Errorf("connect SOCKS5 proxy: %w", err)
	}
	ok := false
	defer func() {
		if !ok {
			conn.Close()
		}
	}()
	deadline, _ := ctx.Deadline()
	conn.SetDeadline(deadline)
	canceled := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { conn.Close(); close(canceled) })
	defer func() {
		if !stop() {
			<-canceled
		}
		if ok {
			conn.SetDeadline(time.Time{})
		}
	}()
	method := byte(0)
	if d.username != "" {
		method = 2
	}
	if err = write(conn, []byte{5, 1, method}); err != nil {
		return nil, err
	}
	reply := make([]byte, 2)
	if _, err = io.ReadFull(conn, reply); err != nil {
		return nil, fmt.Errorf("SOCKS5 negotiation: %w", err)
	}
	if reply[0] != 5 || reply[1] != method {
		return nil, errors.New("SOCKS5 proxy rejected authentication method")
	}
	if method == 2 {
		auth := append([]byte{1, byte(len(d.username))}, d.username...)
		auth = append(auth, byte(len(d.password)))
		auth = append(auth, d.password...)
		if err = write(conn, auth); err != nil {
			return nil, err
		}
		if _, err = io.ReadFull(conn, reply); err != nil {
			return nil, err
		}
		if reply[0] != 1 || reply[1] != 0 {
			return nil, errors.New("SOCKS5 authentication rejected")
		}
	}
	if err = write(conn, request); err != nil {
		return nil, err
	}
	header := make([]byte, 4)
	if _, err = io.ReadFull(conn, header); err != nil {
		return nil, err
	}
	if header[0] != 5 || header[2] != 0 {
		return nil, errors.New("invalid SOCKS5 response")
	}
	if header[1] != 0 {
		return nil, fmt.Errorf("SOCKS5 CONNECT rejected (code %d)", header[1])
	}
	size := 0
	switch header[3] {
	case 1:
		size = 4
	case 4:
		size = 16
	case 3:
		b := []byte{0}
		if _, err = io.ReadFull(conn, b); err != nil {
			return nil, err
		}
		size = int(b[0])
	default:
		return nil, errors.New("invalid SOCKS5 address type")
	}
	if _, err = io.CopyN(io.Discard, conn, int64(size+2)); err != nil {
		return nil, err
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	ok = true
	return conn, nil
}

func write(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}
