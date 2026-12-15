//go:build !darwin

package systemtun

import (
	"errors"
	"net/netip"
)

func ConfigureMappingDNS(string, netip.AddrPort, []string) (func() error, error) {
	return nil, errors.New("TUN hostname mappings currently require macOS")
}
