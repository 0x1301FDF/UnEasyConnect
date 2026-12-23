package atrust

import (
	"io"
	"net"
	"sync"
)

type L3Conn struct {
	l3Tunnel  *L3Tunnel
	proxy     *tunDomains
	fragments fragments
	recvLock  sync.Mutex
	closeCh   chan struct{}
	closeOnce sync.Once
}

// try best to read, if return err!=nil, please panic
func (c *L3Conn) Read(p []byte) (n int, err error) {
	c.recvLock.Lock()
	defer c.recvLock.Unlock()
	select {
	case data := <-c.l3Tunnel.dataChan:
		if len(p) < len(data) {
			return 0, io.ErrShortBuffer
		}
		n = copy(p, data)
		return n, nil
	case <-c.closeCh:
		return 0, net.ErrClosed
	case <-c.l3Tunnel.closeCh:
		return 0, io.EOF
	}
}

func (c *L3Conn) Write(p []byte) (int, error) {
	select {
	case <-c.closeCh:
		return 0, net.ErrClosed
	case <-c.l3Tunnel.closeCh:
		return 0, net.ErrClosed
	default:
	}
	packet := p
	if c.proxy != nil {
		packet = c.fragments.assemble(p)
		if !validTransportPacket(packet) {
			return len(p), nil
		}
	}
	if err := c.processIPV4(packet); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *L3Conn) Close() error {
	c.closeOnce.Do(func() { close(c.closeCh) })
	return nil
}

func (t *L3Tunnel) NewL3Conn() (io.ReadWriteCloser, error) {
	conn := &L3Conn{
		l3Tunnel: t,
		closeCh:  make(chan struct{}),
	}

	return conn, nil
}
