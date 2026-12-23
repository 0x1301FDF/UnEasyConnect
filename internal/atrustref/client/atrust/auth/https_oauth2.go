package auth

import (
	"net/url"

	"uneasyconnect/internal/atrustref/client/authchallenge"
)

type HTTPSOauth2Login struct {
	Domain   string
	Code     string
	Callback string
}

func (m HTTPSOauth2Login) AuthType() string {
	return "auth/httpsOauth2"
}

func (m HTTPSOauth2Login) LoginDomain() string {
	return m.Domain
}

func (m HTTPSOauth2Login) login(s *Session, authInfo AuthInfo) error {
	callback := m.Callback
	if callback == "" && m.Code != "" {
		callback = s.httpsOauth2CallbackFromCode(m.Domain, m.Code)
	}
	return s.externalLogin(authchallenge.ExternalLoginOAuth2, authInfo.LoginURL, m.Domain, callback)
}

func (s *Session) httpsOauth2CallbackFromCode(loginDomain, code string) string {
	params := url.Values{
		"sfDomain": {loginDomain},
		"code":     {code},
		"state":    {"null"},
	}
	return s.baseURL + "/passport/v1/auth/httpsOauth2?" + params.Encode()
}

type OAuthLogin struct{ Domain string }

func (OAuthLogin) AuthType() string      { return "auth/oauth2" }
func (m OAuthLogin) LoginDomain() string { return m.Domain }
func (m OAuthLogin) login(s *Session, info AuthInfo) error {
	return s.externalCallback(authchallenge.ExternalLoginOAuth2, info.LoginURL, m.Domain, "", "/passport/v1/auth/oauth2")
}
