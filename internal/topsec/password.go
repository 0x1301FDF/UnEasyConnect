package topsec

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strconv"
	"strings"
)

// RequiresPasswordChange identifies forced changes supported by the NG flow.
func (e *AuthError) RequiresPasswordChange() bool {
	switch e.Code {
	case -40022, -40023, -40024, -40199:
		return true
	}
	return false
}

func credentialDigest(user, password string) [32]byte {
	return sha256.Sum256([]byte(user + "\x00" + password))
}

// ChangePassword continues a rejected login, once, using the same transport and
// cookies. It does not retry an uncertain submission or retain plaintext secrets.
func (c *Client) ChangePassword(ctx context.Context, user, old, next string) error {
	if c.closed || !c.passwordChangePending || c.passwordChangeAttempted || c.authEndpoint == nil {
		return errors.New("TopSAP：当前没有可继续的强制改密请求")
	}
	if credentialDigest(user, old) != c.passwordChangeCredential {
		return errors.New("TopSAP：改密账号或原密码与本次登录不一致")
	}
	if next == "" || next == old || strings.ContainsAny(next, "\x00\r\n") {
		return errors.New("TopSAP：新密码不能为空、包含换行或与原密码相同")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	c.passwordChangeAttempted = true
	c.passwordChangePending = false
	c.passwordChangeCredential = [32]byte{}
	encode := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	// Official NG MakeHTTPPacketForModifyPasswd: P1 is old, P2 is new.
	form := url.Values{"U": {encode(user)}, "P1": {encode(old)}, "P2": {encode(next)}}
	for _, pair := range [][2]string{{"topsecsvportallogodir", "default"}, {"topsecsvuilanguage", "chinese"}, {"login_err_num", "0"}, {"sv_un", encode(user)}} {
		c.authHTTP.Jar.SetCookies(c.authEndpoint, []*http.Cookie{{Name: pair[0], Value: pair[1], Path: "/", Secure: true}})
	}
	b, headers, err := c.authRequestWithHeaders(ctx, c.authEndpoint, "/vone/chg_pwd", form)
	if err != nil {
		return fmt.Errorf("TopSAP：无法确认改密结果，请通过官方客户端确认后再操作；未自动重试：%w", err)
	}
	code, err := passwordChangeStatus(b, headers)
	if err != nil {
		return err
	}
	if code != 0 {
		return &AuthError{Code: code}
	}
	// The rejected login is not a session. Start fresh authentication while keeping
	// the device identity and the one-change limit for this client lifetime.
	c.authHTTP.CloseIdleConnections()
	c.http.CloseIdleConnections()
	c.http.Jar, _ = cookiejar.New(nil)
	c.authHTTP = nil
	c.authEndpoint = nil
	c.attempted = false
	c.captchaRequired = false
	c.captchaFetched = false
	return nil
}

func passwordChangeStatus(b []byte, headers http.Header) (int, error) {
	invalid := errors.New("TopSAP：改密响应无法识别，结果未确认，请通过官方客户端确认；未自动重试")
	var result struct {
		Ret *int `json:"Ret"`
	}
	bodyOK := json.Unmarshal(b, &result) == nil && result.Ret != nil
	values := headers.Values("X-sv-ret")
	if len(values) != 0 {
		if len(values) != 1 {
			return 0, invalid
		}
		code, err := strconv.Atoi(strings.TrimSpace(values[0]))
		if err != nil || (bodyOK && code != *result.Ret) {
			return 0, invalid
		}
		return code, nil
	}
	if !bodyOK {
		return 0, invalid
	}
	return *result.Ret, nil
}
