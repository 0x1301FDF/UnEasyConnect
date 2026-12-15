//go:build !darwin && !linux && !windows

package systemtun

import (
	"errors"
	"golang.zx2c4.com/wireguard/tun"
	"net/netip"
)

func CheckSupport() error                                       { return errors.New("system TUN mode supports macOS, Linux and Windows") }
func createDevice(netip.Addr, Plan) (tun.Device, string, error) { return nil, "", CheckSupport() }
func configureDNS(string, Plan) (func() error, error)           { return nil, CheckSupport() }

func AddRoute(string, netip.Addr) error { return CheckSupport() }
