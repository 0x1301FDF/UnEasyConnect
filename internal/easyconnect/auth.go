package easyconnect

import (
	"context"
	"crypto/tls"
	"errors"
	"github.com/pquerna/otp/totp"
	"net/http"
	"net/url"
	"strings"
	"time"
)

func (c *Client) answer(ctx context.Context, ch Challenge) (string, error) {
	if c.challenge == nil {
		return "", errors.New("gateway requires " + ch.Kind + " authentication; no challenge handler configured")
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	code, err := c.challenge(ctx, ch)
	if err != nil {
		return "", err
	}
	code = strings.TrimSpace(code)
	if code == "" {
		return "", errors.New("empty authentication code")
	}
	return code, nil
}
func (c *Client) additionalAuth(ctx context.Context, fields map[string]string) error {
	for step := 0; step < 4; step++ {
		next, service := fields["NextAuth"], fields["NextService"]
		var body []byte
		var err error
		switch {
		case next == "2" || service == "auth/sms":
			if c.nonInteractive {
				return errors.New("SMS authentication required; restart in an interactive terminal")
			}
			body, err = c.requestRaw(ctx, "POST", "/por/login_sms.csp?apiversion=1", nil)
			if err != nil {
				return err
			}
			if !strings.Contains(string(body), "验证码已发送到您的手机") && !strings.Contains(string(body), "请输入验证码：") && !strings.Contains(string(body), "<USER_PHONE>") {
				return errors.New("unexpected SMS challenge response")
			}
			code, e := c.answer(ctx, Challenge{Kind: "sms"})
			if e != nil {
				return e
			}
			body, err = c.requestRaw(ctx, "POST", "/por/login_sms1.csp?apiversion=1", url.Values{"svpn_inputsms": {code}})
		case next == "7" || service == "auth/token":
			var code string
			if c.totpSecret != "" {
				code, err = totp.GenerateCode(c.totpSecret, time.Now())
			} else {
				code, err = c.answer(ctx, Challenge{Kind: "totp"})
			}
			if err != nil {
				return err
			}
			body, err = c.requestRaw(ctx, "POST", "/por/login_token.csp", url.Values{"svpn_inputtoken": {code}})
		case next == "0":
			if c.certificate == nil {
				return errors.New("gateway requires client certificate; configure client_cert and client_key")
			}
			tr := c.http.Transport.(*http.Transport).Clone()
			tr.TLSClientConfig = c.tls.Clone()
			tr.TLSClientConfig.Certificates = []tls.Certificate{*c.certificate}
			tr.TLSClientConfig.Renegotiation = tls.RenegotiateOnceAsClient
			old := c.http.Transport
			c.http.CloseIdleConnections()
			c.http.Transport = tr
			body, err = c.requestRaw(ctx, "POST", "/por/login_cert.csp?anti_replay=1&encrypt=1&type=cs", nil)
			tr.CloseIdleConnections()
			c.http.Transport = old
		default:
			return errors.New("unsupported additional EasyConnect authentication")
		}
		if err != nil {
			return err
		}
		parsed, parseErr := parseXML(body)
		if parseErr == nil {
			if sid := parsed["TwfID"]; sid != "" {
				if !validSession(sid) {
					return errors.New("invalid authentication session")
				}
				c.session = sid
			}
		}
		text := string(body)
		success := false
		switch {
		case next == "2" || service == "auth/sms":
			success = strings.Contains(text, "Auth sms suc") || strings.Contains(text, "欢迎访问")
		case next == "7" || service == "auth/token":
			success = strings.Contains(text, "Totp auth succ")
		case next == "0":
			success = parsed["Result"] == "1" || strings.Contains(text, "Auth cert suc") || strings.Contains(text, "Login successfully")
		}
		if !success {
			return errors.New("additional authentication rejected")
		}
		fields = parsed
		if fields["NextAuth"] != "" && fields["NextAuth"] != "-1" || strings.HasPrefix(fields["NextService"], "auth/") {
			continue
		}
		return nil
	}
	return errors.New("too many authentication steps")
}
