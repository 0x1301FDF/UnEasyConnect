package auth

import (
	"net/url"

	"uneasyconnect/internal/atrustref/client/authchallenge"
)

type CASLogin struct {
	Domain string
	Ticket string
}

func (m CASLogin) AuthType() string {
	return "auth/cas"
}

func (m CASLogin) LoginDomain() string {
	return m.Domain
}

func (m CASLogin) login(s *Session, authInfo AuthInfo) error {
	callback := ""
	if m.Ticket != "" {
		callback = s.casCallbackFromTicket(m.Domain, m.Ticket)
	}
	return s.externalLogin(authchallenge.ExternalLoginCAS, authInfo.LoginURL, m.Domain, callback)
}

func (s *Session) casCallbackFromTicket(loginDomain, ticket string) string {
	params := url.Values{
		"sfDomain": {loginDomain},
		"ticket":   {ticket},
	}
	return s.baseURL + "/passport/v1/auth/cas?" + params.Encode()
}
