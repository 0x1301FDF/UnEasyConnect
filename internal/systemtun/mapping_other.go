//go:build !darwin && !linux && !windows

package systemtun

import (
	"errors"
	"net/netip"
)

func ConfigureMappingDNS(string, netip.AddrPort, []string, Plan) (func() error, error) {
	return nil, errors.New("TUN hostname mappings unsupported on this platform")
}
