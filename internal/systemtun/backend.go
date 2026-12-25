package systemtun

import (
	"fmt"
	"net/netip"
)

// Backend is scoped to the lifetime of a connection, including retries.
// A Link owns one attempt's interface and its network settings.
type Backend func(netip.Addr, PacketTunnel, Plan) (Link, error)

type Link interface {
	InterfaceName() string
	Errors() <-chan error
	AddRoute(netip.Addr) error
	MapDNS(netip.AddrPort) (func() error, error)
	Close() error
}

type localLink struct {
	*Session
	plan Plan
}

func OpenLocal(ip netip.Addr, transport PacketTunnel, plan Plan) (Link, error) {
	s, err := Open(ip, transport, plan)
	if err != nil {
		return nil, err
	}
	return &localLink{s, plan}, nil
}
func (s *localLink) InterfaceName() string { return s.Name }
func (s *localLink) AddRoute(ip netip.Addr) error {
	if s.skipped[ip] != "" {
		return fmt.Errorf("%s 正由其他 VPN 或网络工具使用，暂时无法通过当前 VPN 访问该地址。", ip)
	}
	return AddRoute(s.Name, ip)
}
func (s *localLink) MapDNS(addr netip.AddrPort) (func() error, error) {
	return ConfigureMappingDNS(s.Name, addr, s.plan.Mappings, s.plan)
}
