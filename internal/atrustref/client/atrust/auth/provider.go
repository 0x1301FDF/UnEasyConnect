package auth

import (
	"encoding/json"
	"errors"
	"net/url"
	"strings"

	"uneasyconnect/internal/atrustref/client/authchallenge"
)

type providerConfigs struct {
	DingTalkQrcodeConf    json.RawMessage `json:"dingTalkQrcodeConf,omitempty"`
	GovDingTalkQrcodeConf json.RawMessage `json:"govDingTalkQrcodeConf,omitempty"`
	FeishuQrcodeConf      json.RawMessage `json:"feishuQrcodeConf,omitempty"`
	QyWechatQrcodeConf    json.RawMessage `json:"qyWechatQrcodeConf,omitempty"`
}

func (p providerConfigs) config(kind string) json.RawMessage {
	switch kind {
	case "auth/dingtalk":
		return p.DingTalkQrcodeConf
	case "auth/govDingtalk":
		return p.GovDingTalkQrcodeConf
	case "auth/feishu":
		return p.FeishuQrcodeConf
	case "auth/qywechat":
		return p.QyWechatQrcodeConf
	}
	return nil
}

// Keep the domain-specific settings ahead of the singleton fallback. Never
// include provider configuration or state in probe JSON.
func (i *AuthInfo) prepareProvider(host string, defaults providerConfigs) {
	raw := i.config(i.AuthType)
	i.providerConfigs = providerConfigs{}
	if i.LoginURL != "" {
		return
	}
	if len(raw) == 0 {
		raw = defaults.config(i.AuthType)
	}
	var p struct {
		Require                                                   string `json:"require_url"`
		Redirect                                                  string `json:"redirect_uri"`
		Response                                                  string `json:"response_type"`
		AppID, AgentID, AppKey, State, Scope, AuthType, EmbedMode string
		ClientID                                                  string `json:"client_id"`
	}
	if len(raw) == 0 || json.Unmarshal(raw, &p) != nil || p.State == "" {
		return
	}
	dest, err := url.Parse(p.Redirect)
	if err != nil || !sameGateway(dest, host) || dest.EscapedPath() != "/passport/v1/"+i.AuthType {
		return
	}
	entry, err := url.Parse(p.Require)
	if err != nil || entry.Scheme != "https" || entry.Hostname() == "" || entry.User != nil {
		return
	}
	q := entry.Query()
	q.Set("state", p.State)
	q.Set("redirect_uri", p.Redirect)
	if p.Response != "" {
		q.Set("response_type", p.Response)
	}
	if p.Scope != "" {
		q.Set("scope", p.Scope)
	}
	switch i.AuthType {
	case "auth/qywechat":
		if p.AppID == "" || p.AgentID == "" {
			return
		}
		q.Set("appid", p.AppID)
		q.Set("agentid", p.AgentID)
	case "auth/dingtalk":
		if p.AppID != "" {
			q.Set("appid", p.AppID)
		} else if p.AppKey != "" {
			q.Set("client_id", p.AppKey)
		} else {
			return
		}
	case "auth/feishu":
		if p.AppID == "" {
			return
		}
		q.Set("client_id", p.AppID)
	case "auth/govDingtalk":
		if p.ClientID == "" {
			return
		}
		q.Set("client_id", p.ClientID)
		q.Set("authType", p.AuthType)
		q.Set("embedMode", p.EmbedMode)
	default:
		return
	}
	entry.RawQuery = q.Encode()
	i.LoginURL = entry.String()
}

type ProviderLogin struct{ Kind, Domain string }

func (m ProviderLogin) AuthType() string    { return m.Kind }
func (m ProviderLogin) LoginDomain() string { return m.Domain }
func (m ProviderLogin) login(s *Session, info AuthInfo) error {
	switch m.Kind {
	case "auth/dingtalk", "auth/feishu", "auth/govDingtalk", "auth/qywechat":
	default:
		return errors.New("未知扫码登录方式")
	}
	state, err := browserState(authchallenge.ExternalLoginOAuth2, info.LoginURL)
	if err != nil || strings.TrimSpace(state) == "" {
		return errors.New("第三方登录缺少有效会话标识")
	}
	return s.externalCallback(authchallenge.ExternalLoginOAuth2, info.LoginURL, m.Domain, "", "/passport/v1/"+m.Kind)
}
