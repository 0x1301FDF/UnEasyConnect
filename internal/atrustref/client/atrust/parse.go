package atrust

import (
	"encoding/json"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"inet.af/netaddr"
	"uneasyconnect/internal/atrustref/client"
	"uneasyconnect/internal/atrustref/internal/ipresource"
	"uneasyconnect/internal/atrustref/log"
)

type ClientResource struct {
	Data struct {
		AppList struct {
			Data struct {
				AppInfo []struct {
					Apps []resourceApp
				}

				Config struct {
					NodeGroupConf struct {
						MajorNodeGroup struct {
							ID string
						}
						NodeGroupList []struct {
							RouteStrategy RouteStrategy
							AddressInfo   []struct {
								Address string
								Type    string
							}
							ID string
						}
					}
				}
			}
		}

		SDPPolicy struct {
			Data struct {
				ClientOption struct {
					Tun0RTT struct {
						MaxIdleConnNum    int64 `json:"maxIdleConnNum"`
						MaxIdleLingerTime int64 `json:"maxIdleLingerTime"`
						MinIdleConnNum    int64 `json:"minIdleConnNum"`
						Enable            bool  `json:"enable"`
						PreConnNum        int64 `json:"preConnNum"`
					} `json:"tun0rtt"`

					DNSOption struct {
						FirstDNS  string
						SecondDNS string
					}

					DNSOptionV2 struct {
						FirstDNS  string
						SecondDNS string
					}
				}
			}
		}
	}
}

type resourceApp struct {
	ID                 string
	NodeGroupID        string
	AccessModel        string
	EnableTCPPrefL3    bool
	AddrPretend        any `json:"addrPretend"`
	AddressList        []resourceAddress
	ExcludeAddressList []resourceAddress
}

type resourceAddress struct {
	Protocol string
	Port     string
	Host     string
	IP       []string
}

func resourceAddrPretend(value any) bool {
	if value, ok := value.(bool); ok {
		return value
	}
	return true
}

func (c *Client) parseResource(resource []byte) error {
	log.Println("Parsing resource...")

	var clientResource ClientResource
	err := json.Unmarshal(resource, &clientResource)
	if err != nil {
		return err
	}

	ipSetBuilder := netaddr.IPSetBuilder{}
	c.ipResources = make([]client.IPResource, 0)
	c.domainResources = make(client.DomainResources)
	c.exclusions = make(map[string][]resourceAddress)
	c.dnsResource = make(map[string][]net.IP)

	for _, app := range clientResource.Data.AppList.Data.AppInfo {
		for _, appItem := range app.Apps {
			if appItem.AccessModel != "L3VPN" {
				log.DebugPrintf("Ignore unsupported aTrust access model %q for app %s", appItem.AccessModel, appItem.ID)
				continue
			}
			if len(appItem.ExcludeAddressList) > 0 {
				c.exclusions[appItem.ID] = append(c.exclusions[appItem.ID], appItem.ExcludeAddressList...)
			}
			for _, address := range appItem.AddressList {
				if address.Protocol == "icmp" {
					// ICMP has no transport port. Keep the protocol restriction.
					address.Port = "0"
				}
				if address.Protocol == "tcp" || address.Protocol == "udp" || address.Protocol == "all" || address.Protocol == "icmp" {
					// Handle port
					portStr := address.Port
					var portMin, portMax int
					if strings.Contains(portStr, "-") {
						// Handle port range
						ports := strings.Split(portStr, "-")
						if len(ports) != 2 {
							log.DebugPrintf("invalid port range: %s", portStr)
							continue
						}
						portMin, err = strconv.Atoi(ports[0])
						if err != nil {
							log.DebugPrintf("invalid port range: %s", portStr)
							continue
						}
						portMax, err = strconv.Atoi(ports[1])
						if err != nil {
							log.DebugPrintf("invalid port range: %s", portStr)
							continue
						}
					} else {
						// Handle single port
						portMin, err = strconv.Atoi(portStr)
						if err != nil {
							log.DebugPrintf("invalid port: %s", portStr)
							continue
						}
						portMax = portMin // Single port means min and max are the same
					}

					// Handle host
					hostStr := address.Host
					isDomain := false
					// First, try to parse the host as an IP address
					ip := net.ParseIP(hostStr)
					if ip == nil {
						// Try to parse as CIDR notation (e.g. 10.13.0.0/16)
						if _, ipNet, cidrErr := net.ParseCIDR(hostStr); cidrErr == nil {
							ip4 := ipNet.IP.To4()
							if ip4 != nil {
								ipMax4 := make(net.IP, len(ip4))
								for i := range ip4 {
									ipMax4[i] = ip4[i] | ^ipNet.Mask[i]
								}
								ipSetBuilder.AddPrefix(netaddr.MustParseIPPrefix(hostStr))

								c.ipResources = append(c.ipResources, client.IPResource{
									IPMin:           ip4.To16(),
									IPMax:           ipMax4.To16(),
									PortMin:         portMin,
									PortMax:         portMax,
									Protocol:        address.Protocol,
									AppID:           appItem.ID,
									NodeGroupID:     appItem.NodeGroupID,
									EnableTCPPrefL3: appItem.EnableTCPPrefL3,
								})

								log.DebugPrintf("Add CIDR: %s (%s ~ %s), Port range: %d ~ %d, [%s]", hostStr, ip4, ipMax4, portMin, portMax, address.Protocol)
							} else {
								log.DebugPrintf("IPv6 CIDR found: %s, skipping", hostStr)
							}
						} else if ipParts := strings.Split(hostStr, "-"); len(ipParts) == 2 {
							ipMin := net.ParseIP(ipParts[0])
							ipMax := net.ParseIP(ipParts[1])
							if ipMin != nil && ipMax != nil {
								// It's a range of IP addresses
								if ipMin.To4() != nil {
									ipSetBuilder.AddRange(netaddr.IPRangeFrom(netaddr.MustParseIP(ipMin.String()), netaddr.MustParseIP(ipMax.String())))

									c.ipResources = append(c.ipResources, client.IPResource{
										IPMin:           ipMin,
										IPMax:           ipMax,
										PortMin:         portMin,
										PortMax:         portMax,
										Protocol:        address.Protocol,
										AppID:           appItem.ID,
										NodeGroupID:     appItem.NodeGroupID,
										EnableTCPPrefL3: appItem.EnableTCPPrefL3,
									})

									log.DebugPrintf("Add IP range: %s ~ %s, Port range: %d ~ %d, [%s]", ipMin, ipMax, portMin, portMax, address.Protocol)
								} else {
									log.DebugPrintf("IPv6 address range found: %s ~ %s, skipping", ipMin, ipMax)
								}
							} else {
								isDomain = true
							}
						} else {
							isDomain = true
						}
					} else {
						// It's an IP address
						if ip.To4() != nil {
							ipSetBuilder.Add(netaddr.MustParseIP(ip.String()))

							c.ipResources = append(c.ipResources, client.IPResource{
								IPMin:           ip,
								IPMax:           ip,
								PortMin:         portMin,
								PortMax:         portMax,
								Protocol:        address.Protocol,
								AppID:           appItem.ID,
								NodeGroupID:     appItem.NodeGroupID,
								EnableTCPPrefL3: appItem.EnableTCPPrefL3,
							})

							log.DebugPrintf("Add IP: %s, Port range: %d ~ %d, [%s]", ip, portMin, portMax, address.Protocol)
						} else {
							log.DebugPrintf("IPv6 address found: %s, skipping", ip)
						}
					}

					if isDomain {
						domain := normalizePolicyDomain(hostStr)
						if domain == "" {
							log.DebugPrintf("Ignore unsupported domain pattern: %s", hostStr)
							continue
						}
						c.addDomainResource(domain, address, client.DomainResource{
							PortMin:         portMin,
							PortMax:         portMax,
							Protocol:        address.Protocol,
							AppID:           appItem.ID,
							NodeGroupID:     appItem.NodeGroupID,
							EnableTCPPrefL3: appItem.EnableTCPPrefL3,
							AddrPretend:     resourceAddrPretend(appItem.AddrPretend),
						}, &ipSetBuilder)
					}
				}
			}
		}
	}

	dnsOption := clientResource.Data.SDPPolicy.Data.ClientOption.DNSOption
	if dnsOption.FirstDNS == "" {
		dnsOption = clientResource.Data.SDPPolicy.Data.ClientOption.DNSOptionV2
	}
	c.dnsServers = c.dnsServers[:0]
	for _, server := range []string{dnsOption.FirstDNS, dnsOption.SecondDNS} {
		if server != "" {
			c.dnsServers = append(c.dnsServers, server)
		}
	}
	if len(c.dnsServers) > 0 {
		c.dnsServer = c.dnsServers[0]
		log.DebugPrintf("Set DNS servers: %v", c.dnsServers)
	} else {
		c.dnsServer = ""
		log.DebugPrintf("No DNS server found")
	}
	c.MajorNodeGroup = clientResource.Data.AppList.Data.Config.NodeGroupConf.MajorNodeGroup.ID
	c.NodeGroups = make(map[string]NodeGroup)
	for _, nodeGroup := range clientResource.Data.AppList.Data.Config.NodeGroupConf.NodeGroupList {
		addresses := NodeGroup{RouteStrategy: nodeGroup.RouteStrategy.defaults()}
		for _, addressInfo := range nodeGroup.AddressInfo {
			address := nodeAddress(addressInfo.Address, c.serverAddress)
			if address == "" {
				log.DebugPrintf("Ignore invalid node address in group %s", nodeGroup.ID)
				continue
			}
			switch strings.ToLower(addressInfo.Type) {
			case "wan":
				addresses.WAN = append(addresses.WAN, address)
			case "lan":
				addresses.LAN = append(addresses.LAN, address)
			default:
				log.DebugPrintf("Ignore node with unsupported type %q: %s", addressInfo.Type, address)
			}

			// Remove ip from ipSetBuilder to prevent circular routing
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				continue
			}
			ip := net.ParseIP(host)
			if ip != nil && ip.To4() != nil {
				ipSetBuilder.Remove(netaddr.MustParseIP(ip.String()))
				log.DebugPrintf("Remove IP from IP set to prevent circular routing: %s", ip)
			}
		}
		c.NodeGroups[nodeGroup.ID] = addresses
		log.DebugPrintf(
			"Node Group ID: %s, WAN Addresses: %v, LAN Addresses: %v",
			nodeGroup.ID,
			addresses.WAN,
			addresses.LAN,
		)
	}

	c.ipSet, _ = ipSetBuilder.IPSet()
	c.resourceIndex = ipresource.New(c.ipResources)

	return nil
}

// Keep the combined host list for resource reporting and IP routes, but
// never use it as a backend list across different applications or ports.
func (c *Client) addDomainResource(domain string, address resourceAddress, rule client.DomainResource, set *netaddr.IPSetBuilder) {
	// Gateways can split one service's addresses across multiple entries.
	grants := c.domainResources[domain]
	i := slices.IndexFunc(grants, func(prior client.DomainResource) bool {
		prior.Mapping = nil
		return prior == rule
	})
	if i < 0 {
		i = len(grants)
		grants = append(grants, rule)
		c.domainResources[domain] = grants
	}
	for _, raw := range address.IP {
		ip := net.ParseIP(raw)
		if ip.To4() == nil {
			continue
		}
		addr := netip.AddrFrom4([4]byte(ip.To4()))
		set.Add(netaddr.IPFrom4(addr.As4()))
		c.dnsResource[address.Host] = append(c.dnsResource[address.Host], ip)
		c.ipResources = append(c.ipResources, client.IPResource{
			IPMin: ip, IPMax: ip, PortMin: rule.PortMin, PortMax: rule.PortMax,
			Protocol: rule.Protocol, AppID: rule.AppID, NodeGroupID: rule.NodeGroupID,
			EnableTCPPrefL3: rule.EnableTCPPrefL3,
		})
		if strings.HasPrefix(domain, ".") || !addr.IsGlobalUnicast() {
			continue
		}
		if grants[i].Mapping == nil {
			grants[i].Mapping = &client.DomainMapping{}
		}
		m := grants[i].Mapping
		if !slices.Contains(m.IPs, addr) {
			m.IPs = append(m.IPs, addr)
		}
	}
}

func normalizePolicyDomain(domain string) string {
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if strings.HasPrefix(domain, "*.") {
		return domain[1:]
	}
	if strings.Contains(domain, "*") {
		return ""
	}
	return domain
}

// Excluded checks only the selected application, including when a domain
// is carried over an IP tunnel. Do not retry a denied target on another path.
func (c *Client) Excluded(app, host string, ip netip.Addr, protocol string, port int) bool {
	for _, rule := range c.exclusions[app] {
		if rule.Protocol != "" && rule.Protocol != "all" && rule.Protocol != protocol {
			continue
		}
		if rule.Port != "" && rule.Port != "*" && protocol != "icmp" {
			min, max, ranged := strings.Cut(rule.Port, "-")
			if !ranged {
				max = min
			}
			lo, e1 := strconv.Atoi(min)
			hi, e2 := strconv.Atoi(max)
			if e1 == nil && e2 == nil && (port < lo || port > hi) {
				continue
			}
		}
		name := normalizePolicyDomain(rule.Host)
		if rule.Host == "*" || host != "" && (name == host || strings.HasPrefix(name, ".") && strings.HasSuffix(host, name)) {
			return true
		}
		if !ip.IsValid() {
			continue
		}
		if name == ip.String() || slices.Contains(rule.IP, ip.String()) {
			return true
		}
		if r, err := netip.ParsePrefix(name); err == nil && r.Contains(ip) {
			return true
		}
		if start, end, ok := strings.Cut(name, "-"); ok {
			a, e1 := netip.ParseAddr(start)
			b, e2 := netip.ParseAddr(end)
			if e1 == nil && e2 == nil && !ip.Less(a) && !b.Less(ip) {
				return true
			}
		}
	}
	return false
}
