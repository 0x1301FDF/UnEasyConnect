package topsec

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
)

// FetchPortalResources reads the authenticated portal resource document. The
// format is still under investigation: callers must not log the raw document
// or interpret it as an approved system routing plan.
func (c *Client) FetchPortalResources(ctx context.Context) ([]byte, error) {
	if c.closed || c.session == "" || c.authEndpoint == nil {
		return nil, errors.New("TopSAP authenticated session required")
	}
	// The server may return the session in JSON instead of Set-Cookie.
	c.authHTTP.Jar.SetCookies(c.authEndpoint, []*http.Cookie{{Name: "topafasfasfassession_id", Value: c.session, Path: "/", Secure: true}})
	for _, name := range []string{"pf_plugin_switch", "na_plugin_switch"} {
		c.authHTTP.Jar.SetCookies(c.authEndpoint, []*http.Cookie{{Name: name, Value: "yes", Path: "/", Secure: true}})
	}
	b, _, err := c.authRequest(ctx, c.authEndpoint, "/vone/portal/res_list", nil)
	return b, err
}

// PortalResource describes an advertised portal item, not a tunnel route grant.
type PortalResource struct {
	Name     string `json:"name"`
	IP       string `json:"ip"`
	Mask     string `json:"mask"`
	Subnet   string `json:"subnet"`
	Domain   string `json:"domain"`
	Port     string `json:"port"`
	Protocol string `json:"protocol"`
	Module   string `json:"module"`
}

func ParsePortalResources(b []byte) ([]PortalResource, error) {
	if len(b) > 1<<20 {
		return nil, errors.New("TopSAP resource response too large")
	}
	b, err := normalizeObjectKeys(b)
	if err != nil {
		return nil, err
	}
	var items []PortalResource
	if json.Unmarshal(b, &items) != nil || items == nil {
		return nil, errors.New("invalid TopSAP portal resource list")
	}
	return items, nil
}
