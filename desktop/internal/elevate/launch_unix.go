//go:build darwin || linux

package elevate

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"time"

	"uneasyconnect/internal/systemtun"
)

func privileged() bool { return os.Geteuid() == 0 }
func prepare() error {
	if err := os.Chdir("/"); err != nil {
		return err
	}
	if err := os.Setenv("PATH", "/usr/sbin:/usr/bin:/sbin:/bin"); err != nil {
		return err
	}
	return systemtun.CheckSupport()
}
func listen() (net.Listener, func(), error) {
	// A short private path also fits Darwin's sockaddr_un.
	dir, err := os.MkdirTemp("/tmp", "uec-")
	if err != nil {
		return nil, nil, err
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(dir, "tun"), Net: "unix"})
	if err != nil {
		os.Remove(dir)
		return nil, nil, err
	}
	return l, func() { l.Close(); os.Remove(dir) }, nil
}
func dialParent(path string, pid int) (net.Conn, error) {
	c, err := net.DialTimeout("unix", path, 5*time.Second)
	if err != nil {
		return nil, err
	}
	peer, _, err := credentials(c)
	if err != nil || peer != pid {
		c.Close()
		return nil, errors.New("invalid TUN parent")
	}
	return c, nil
}
func verifyHelper(_ context.Context, c net.Conn, _ <-chan uint32) error {
	_, uid, err := credentials(c)
	if err != nil || uid != 0 {
		return errors.New("无法验证临时网络进程的管理员身份")
	}
	return nil
}
func credentials(c net.Conn) (int, uint32, error) {
	raw, err := c.(*net.UnixConn).SyscallConn()
	if err != nil {
		return 0, 0, err
	}
	var pid int
	var uid uint32
	var inner error
	if err = raw.Control(func(fd uintptr) { pid, uid, inner = peerCredentials(int(fd)) }); err != nil {
		return 0, 0, err
	}
	return pid, uid, inner
}
