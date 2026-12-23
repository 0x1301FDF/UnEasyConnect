package atrust

import (
	"encoding/json"
	"errors"
	"net/url"
	"strings"
)

// Application is a display-only portal entry. Never turn a WEB address into
// a route or pass gateway cookies to a linked application.
type Application struct {
	Name      string `json:"name"`
	Model     string `json:"accessModel"`
	Extension string `json:"extendModel,omitempty"`
	Address   string `json:"accessAddress,omitempty"`
}

func (c *Client) WebApplications() []Application { return c.webApps }
func (c *Client) Applications() ([]Application, error) {
	if c.login.SID == "" || c.session == nil {
		return nil, errors.New("not authenticated")
	}
	raw, err := c.session.ClientResource()
	if err != nil {
		return nil, err
	}
	return parseApplications(raw)
}
func parseApplications(raw []byte) ([]Application, error) {
	var r struct {
		Code int
		Data struct {
			AppList struct {
				Code int
				Data struct {
					AppInfo []struct{ Apps []Application }
				}
			}
		}
	}
	if err := json.Unmarshal(raw, &r); err != nil || r.Code != 0 || r.Data.AppList.Code != 0 || r.Data.AppList.Data.AppInfo == nil {
		return nil, errors.New("aTrust 未返回有效应用列表")
	}
	apps := []Application{}
	for _, group := range r.Data.AppList.Data.AppInfo {
		for _, app := range group.Apps {
			u, err := url.Parse(app.Address)
			app.Address = ""
			if app.Model == "WEB" && err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && !strings.Contains(u.Host, "\\") {
				// Do not print transient query credentials or fragments in diagnostic output.
				u.RawQuery = ""
				u.ForceQuery = false
				u.Fragment = ""
				app.Address = u.String()
				app.Name = displayLabel(app.Name)
			}
			apps = append(apps, app)
		}
	}
	return apps, nil
}
