package auth

import (
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"

	"uneasyconnect/internal/atrustref/client/authchallenge"
)

type QRLogin struct{ Domain string }

func (QRLogin) AuthType() string      { return "auth/qrcode" }
func (m QRLogin) LoginDomain() string { return m.Domain }
func (m QRLogin) login(s *Session, _ AuthInfo) error {
	if s.nonInteractive || s.challengeHandler == nil {
		return errors.New("扫码登录需要手动连接")
	}
	q := WithSharedParams(nil)
	q.Set("rnd", strconv.FormatInt(time.Now().UnixMilli(), 10))
	req, err := http.NewRequestWithContext(s.ctx, http.MethodGet, s.baseURL+"/passport/v1/public/qrcode?"+q.Encode(), nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", UserAgent)
	resp, err := s.request(req)
	if err != nil {
		return err
	}
	image, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	resp.Body.Close()
	if err != nil || resp.StatusCode != 200 || len(image) == 0 || len(image) >= 1<<20 {
		return errors.New("无法获取登录二维码")
	}
	answer, err := s.challengeHandler.HandleCodeChallenge(authchallenge.CodeChallenge{Kind: "qrcode", Image: image})
	if err != nil {
		return err
	}
	if answer.Code != "确认" {
		return errors.New("已取消扫码登录")
	}
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	var uuid string
	for range 60 {
		var r struct {
			Code *int
			Data struct{ Status, UUID string }
		}
		if err := s.passportJSON("user/qrcodeAuthStatus", nil, nil, &r); err != nil {
			return err
		}
		if r.Code == nil || *r.Code != 0 || uuid != "" && uuid != r.Data.UUID {
			return errors.New("登录二维码失效，请重新连接")
		}
		uuid = r.Data.UUID
		switch r.Data.Status {
		case "confirmed":
			step, err := s.requestStep("auth/qrcode", nil, struct{}{})
			s.nextStep = step
			return err
		case "init", "scanned":
			select {
			case <-s.ctx.Done():
				return s.ctx.Err()
			case <-ticker.C:
			}
		default:
			return errors.New("扫码已取消或失效，请重新连接")
		}
	}
	return errors.New("未收到手机确认，请重新连接")
}
