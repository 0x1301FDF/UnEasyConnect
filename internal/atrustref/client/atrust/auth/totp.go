package auth

import (
	"bytes"
	"encoding/base32"
	"encoding/json"
	"errors"
	"fmt"
	"image/png"
	"net/url"
	"strings"
	"time"

	"github.com/boombuler/barcode/qr"
	"github.com/pquerna/otp/totp"
	"uneasyconnect/internal/atrustref/client/authchallenge"
)

type totpSetup struct {
	AllowRebind       gatewayFlag
	Action            string
	Username          string
	UserDirectoryName string
	Issuer            string
	Secret            string
	Algorithm         string
	Digits            json.Number
	Period            json.Number
}

func (s *Session) completeTOTP(step authStep) (authStep, error) {
	var result struct {
		Code *int
		Data struct{ AuthPrepareConf totpSetup }
	}
	if err := s.passportJSON("user/totpInfo", url.Values{"authId": {step.AuthID}}, nil, &result); err != nil {
		return authStep{}, err
	}
	if result.Code == nil || *result.Code != 0 {
		return authStep{}, errors.New("aTrust 查询 TOTP 绑定状态失败")
	}
	conf := result.Data.AuthPrepareConf
	ch := authchallenge.CodeChallenge{Kind: authchallenge.CodeTOTP, Message: "请输入动态口令"}
	var code string
	// After an explicit rebind request the client displays the new
	// provisioning data even if the gateway labels this step "rebinding".
	if step.Rebinding {
		conf.Action = "binding"
	}
	switch conf.Action {
	case "binding", "pending":
		if s.nonInteractive {
			return authStep{}, errors.New("aTrust 需要绑定 TOTP，请手动连接")
		}
		var err error
		ch.Image, err = conf.bindingImage()
		if err != nil {
			return authStep{}, err
		}
		ch.Kind = authchallenge.CodeBindTOTP
		ch.Message = "请用身份验证器扫描二维码，再输入动态口令"
	case "auth", "rebinding":
		ch.CanRebindTOTP = conf.Action == "auth" && bool(conf.AllowRebind)
		if s.totpProvider != nil && conf.Action == "auth" {
			var err error
			code, err = s.totpProvider(s.ctx)
			if err != nil {
				return authStep{}, err
			}
		} else if s.totpSecret != "" && conf.Action == "auth" {
			var err error
			code, err = totp.GenerateCode(s.totpSecret, time.Now())
			if err != nil {
				return authStep{}, errors.New("aTrust 无法生成 TOTP 动态口令")
			}
		}
	default:
		return authStep{}, errors.New("aTrust 返回了未知 TOTP 绑定状态")
	}
	if code == "" {
		if s.nonInteractive {
			return authStep{}, errors.New("aTrust 需要动态口令，请手动连接或配置 vpn.totp_secret")
		}
		response, err := s.challengeHandler.HandleCodeChallenge(ch)
		if err != nil {
			return authStep{}, err
		}
		code = strings.TrimSpace(response.Code)
	}
	if code == "/rebind" && ch.CanRebindTOTP && !s.nonInteractive {
		payload := step.tokenPayload()
		payload["action"] = "rebinding"
		payload["totpToken"] = ""
		payload["isPrevEffect"] = step.ActionType == "prevEffect"
		next, err := s.submitTokenAt("auth/token", payload)
		if err != nil {
			return authStep{}, err
		}
		if next.Service == "" {
			return authStep{}, errors.New("aTrust 未返回重新绑定步骤")
		}
		if next.Service == "auth/totp" {
			next.Rebinding = true
			if next.AuthID == "" {
				next.AuthID = step.AuthID
			}
		}
		return next, nil
	}
	if len(code) != 6 || strings.Trim(code, "0123456789") != "" {
		return authStep{}, fmt.Errorf("请输入 6 位数字动态口令")
	}
	payload := step.tokenPayload()
	payload["totpToken"] = code
	payload["action"] = "auth"
	payload["isPrevEffect"] = step.ActionType == "prevEffect"
	return s.submitTokenAt("auth/token", payload)
}

// Keep the enrollment secret local to this prompt. The QR is never written
// to the profile or sent to an external renderer.
func (c totpSetup) bindingImage() ([]byte, error) {
	invalid := errors.New("aTrust 返回的 TOTP 绑定参数无效")
	secret := strings.ToUpper(strings.TrimRight(c.Secret, "="))
	if len(secret) == 0 || len(secret) > 256 {
		return nil, invalid
	}
	if _, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret); err != nil {
		return nil, invalid
	}
	if c.Digits != "" && c.Digits != "6" || c.Period != "" && c.Period != "30" || c.Algorithm != "" && !strings.EqualFold(c.Algorithm, "SHA1") {
		return nil, errors.New("仅支持 SHA1、6 位、30 秒周期的 TOTP")
	}
	label := c.Username
	if label == "" {
		label = "aTrust"
	}
	if c.UserDirectoryName != "" {
		label = c.UserDirectoryName + "-" + label
	}
	if len(label)+len(c.Issuer) > 512 {
		return nil, invalid
	}
	values := url.Values{"issuer": {c.Issuer}, "secret": {secret}, "digits": {"6"}, "period": {"30"}, "algorithm": {"SHA1"}}
	img, err := qr.Encode("otpauth://totp/"+url.PathEscape(label)+"?"+values.Encode(), qr.M, qr.Auto)
	if err != nil {
		return nil, invalid
	}
	var buf bytes.Buffer
	if png.Encode(&buf, img) != nil {
		return nil, invalid
	}
	return buf.Bytes(), nil
}
