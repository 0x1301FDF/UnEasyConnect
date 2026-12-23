package auth

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strconv"
	"sync"
	"time"

	"uneasyconnect/internal/atrustref/client/authchallenge"
	diag "uneasyconnect/internal/diagnostic"
)

const qrStatusPath = "user/qrcodeAuthStatus"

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
	// Start polling when the prompt can actually show the image. A local
	// acknowledgement alone must never initiate the final login request.
	ctx, cancel := context.WithTimeoutCause(s.ctx, 2*time.Minute, errors.New("手机扫码登录已超时，请重新连接"))
	defer cancel()
	var once sync.Once
	var pollErr error
	wait := func(onScanned func()) error {
		once.Do(func() { pollErr = s.waitForQR(ctx, onScanned) })
		return pollErr
	}
	answer, err := s.challengeHandler.HandleCodeChallenge(authchallenge.CodeChallenge{Kind: "qrcode", Image: image, WaitForQR: wait})
	if err != nil {
		return err
	}
	if answer.Code != "确认" {
		return errors.New("已取消扫码登录")
	}
	if err := wait(nil); err != nil {
		return err
	}
	if err := s.ctx.Err(); err != nil {
		return err
	}
	step, err := s.requestStep("auth/qrcode", nil, struct{}{})
	s.nextStep = step
	return err
}

func (s *Session) waitForQR(ctx context.Context, onScanned func()) (err error) {
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	var uuid string
	polls := 0
	defer func() {
		diag.Printf(s.ctx, "atrust.qrcode polls=%d result=%s", polls, diag.Result(err))
	}()
	for {
		var r struct {
			Code *int
			Data struct{ Status, UUID string }
		}
		polls++
		err = s.passportJSONContext(ctx, qrStatusPath, nil, nil, &r)
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		if err != nil {
			return err
		}
		if r.Code == nil || *r.Code != 0 || uuid != "" && uuid != r.Data.UUID {
			return errors.New("登录二维码失效，请重新连接")
		}
		uuid = r.Data.UUID
		switch r.Data.Status {
		case "confirmed":
			return nil
		case "init":
		case "scanned":
			if onScanned != nil {
				onScanned()
				onScanned = nil
			}
		default:
			return errors.New("扫码已取消或失效，请重新连接")
		}
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case <-ticker.C:
		}
	}
}
