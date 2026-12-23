package auth

import (
	"encoding/json"
	"errors"
	"net/url"
	"strconv"
	"strings"

	"uneasyconnect/internal/atrust/wecom"
	"uneasyconnect/internal/atrustref/client/authchallenge"
)

const weComCallback = wecom.CallbackPath

// WwLogin takes the four fields below. qrCodeApiUrl names a JavaScript
// asset in the official client, never a URL for the user to sign into.
type weComConfig struct {
	AppID    string          `json:"appid"`
	AgentID  json.RawMessage `json:"agentid"`
	Redirect string          `json:"redirect_uri"`
	State    string          `json:"state"`
	Require  string          `json:"require_url"` // Older explicit provider entry.
	Response string          `json:"response_type"`
	Scope    string          `json:"scope"`
}

func (i *AuthInfo) prepareWeCom(host string, raw, fallback json.RawMessage) {
	if i.LoginURL != "" {
		i.weComSource = "login_url"
		state, err := browserState(authchallenge.ExternalLoginOAuth2, i.LoginURL)
		switch {
		case err != nil:
			i.weComProblem = "invalid_login_url"
		case strings.TrimSpace(state) == "":
			i.weComProblem = "missing_state"
		default:
			u, _ := url.Parse(i.LoginURL)
			if q := u.Query(); q.Has("redirect_uri") {
				if len(q["redirect_uri"]) != 1 {
					i.weComProblem = "invalid_redirect"
				} else {
					i.weComProblem = i.checkWeComRedirect(host, q.Get("redirect_uri"))
				}
			}
			if i.weComProblem == "" {
				return
			}
		}
		i.LoginURL = ""
	}

	// Older gateways store the whole object on data. Never mix fields
	// (especially state) from different authentication instances.
	source := "instance"
	if len(raw) == 0 || string(raw) == "null" {
		raw, source = fallback, "global"
	}
	if len(raw) == 0 || string(raw) == "null" {
		if i.weComProblem == "" {
			i.weComSource, i.weComProblem = "none", "missing_config"
		}
		return
	}
	i.weComSource = source
	i.LoginURL, i.weComProblem = i.weComURL(host, raw)
}

func (i AuthInfo) weComURL(host string, raw json.RawMessage) (string, string) {
	var p weComConfig
	if json.Unmarshal(raw, &p) != nil {
		return "", "invalid_config"
	}
	if strings.TrimSpace(p.AppID) == "" {
		return "", "missing_appid"
	}
	if len(p.AgentID) == 0 || string(p.AgentID) == "null" {
		return "", "missing_agentid"
	}
	var agent string
	if json.Unmarshal(p.AgentID, &agent) != nil {
		// Some gateways use a JSON integer. Preserve its exact decimal digits.
		agent = string(p.AgentID)
		if _, err := strconv.ParseUint(agent, 10, 64); err != nil {
			return "", "invalid_agentid"
		}
	}
	if strings.TrimSpace(agent) == "" {
		return "", "missing_agentid"
	}
	if strings.TrimSpace(p.State) == "" {
		return "", "missing_state"
	}
	if reason := i.checkWeComRedirect(host, p.Redirect); reason != "" {
		return "", reason
	}

	entry := p.Require
	if entry == "" {
		entry = wecom.EntryURL
	}
	if _, err := browserState(authchallenge.ExternalLoginOAuth2, entry); err != nil {
		return "", "invalid_require_url"
	}
	u, _ := url.Parse(entry)
	q := u.Query()
	q.Set("appid", p.AppID)
	q.Set("agentid", agent)
	q.Set("state", p.State)
	q.Set("redirect_uri", p.Redirect)
	if wecom.IsEntry(u) {
		q.Set("login_type", "jssdk")
	} else {
		if p.Response != "" {
			q.Set("response_type", p.Response)
		}
		if p.Scope != "" {
			q.Set("scope", p.Scope)
		}
	}
	u.RawQuery = q.Encode()
	return u.String(), ""
}

func (i AuthInfo) checkWeComRedirect(host, raw string) string {
	if raw == "" {
		return "missing_redirect"
	}
	u, err := url.Parse(raw)
	if err != nil || strings.ContainsAny(raw, "#\\") {
		return "invalid_redirect"
	}
	if !sameGateway(u, host) {
		return "redirect_gateway_mismatch"
	}
	if u.EscapedPath() != weComCallback {
		return "redirect_path_mismatch"
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil || len(q["sfDomain"]) > 1 || q.Has("code") || q.Has("error") {
		return "invalid_redirect"
	}
	if q.Has("sfDomain") && q.Get("sfDomain") != i.LoginDomain {
		return "redirect_domain_mismatch"
	}
	return ""
}

func weComError(reason string) error {
	switch reason {
	case "missing_config":
		return errors.New("aTrust 未提供企业微信登录链接或扫码配置（qyWechatQrcodeConf）")
	case "missing_appid":
		return errors.New("企业微信扫码配置缺少 appid")
	case "missing_agentid", "invalid_agentid":
		return errors.New("企业微信扫码配置缺少有效的 agentid")
	case "missing_state":
		return errors.New("企业微信登录缺少会话标识 state")
	case "missing_redirect", "invalid_redirect":
		return errors.New("企业微信扫码配置缺少有效的 redirect_uri")
	case "redirect_gateway_mismatch":
		return errors.New("企业微信回调地址与当前 HTTPS 网关或端口不一致")
	case "redirect_path_mismatch":
		return errors.New("企业微信回调路径应为 " + weComCallback)
	case "redirect_domain_mismatch":
		return errors.New("企业微信回调认证域与所选认证域不一致")
	case "invalid_login_url", "invalid_require_url":
		return errors.New("aTrust 未提供有效的企业微信 HTTPS 登录地址")
	default:
		return errors.New("aTrust 企业微信扫码配置格式无效")
	}
}
