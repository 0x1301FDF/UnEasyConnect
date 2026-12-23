package auth

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"unicode"

	"uneasyconnect/internal/atrustref/client/authchallenge"
)

var ErrPasswordChange = errors.New("网关要求修改密码")

func (s *Session) modifyPassword() (authStep, error) {
	pc := s.passwordChange
	if pc == nil || pc.Old == "" || pc.Prompt == nil || pc.Saved == nil || s.nonInteractive {
		return authStep{}, fmt.Errorf("%w，请手动使用密码登录", ErrPasswordChange)
	}
	// Never submit a second change in the same authentication chain.
	s.passwordChange = nil
	next, err := pc.Prompt()
	if err != nil {
		return authStep{}, fmt.Errorf("%w：%w", ErrPasswordChange, err)
	}
	if next == "" || next == pc.Old || s.antiReplayRand == "" {
		return authStep{}, fmt.Errorf("%w，新密码或网关随机数无效", ErrPasswordChange)
	}
	oldEnc, err := s.encryptChallengeResponse(pc.Old)
	if err != nil {
		return authStep{}, err
	}
	newEnc, err := s.encryptChallengeResponse(next)
	if err != nil {
		return authStep{}, err
	}
	var r stepResponse
	err = s.passportJSON("auth/modifyPwd", nil, url.Values{"oldPassword": {oldEnc}, "newPassword": {newEnc}}, &r)
	if err != nil || r.Code == nil {
		return authStep{}, fmt.Errorf("%w，提交结果未知，请核实后手动连接", ErrPasswordChange)
	}
	if *r.Code != 0 {
		return authStep{}, fmt.Errorf("%w，修改未成功（%d）", ErrPasswordChange, *r.Code)
	}
	pc.Saved(next)
	return authStepFromData(r.Data), nil
}

func (s *Session) confirmAlert(step authStep) (authStep, error) {
	if step.PolicyID != "" && !s.nonInteractive {
		notice, err := s.policyNotice(step.PolicyID)
		if err != nil {
			return authStep{}, err
		}
		step.Alert = notice
	}
	msg := strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return ' '
		}
		return r
	}, step.Alert))
	if s.nonInteractive || s.challengeHandler == nil || msg == "" || strings.EqualFold(msg, "success") || len([]rune(msg)) > 400 || strings.Contains(msg, "<") {
		return authStep{}, errors.New("需要交互确认网关策略，请在官方客户端查看完整告警")
	}
	r, err := s.challengeHandler.HandleCodeChallenge(authchallenge.CodeChallenge{Kind: "alert", Message: msg})
	if err != nil {
		return authStep{}, err
	}
	if r.Code != "确认" {
		return authStep{}, errors.New("未确认网关告警")
	}
	q := url.Values{}
	if step.TaskID != "" {
		q.Set("taskId", step.TaskID)
	}
	return s.requestStep("auth/alert", q, struct{}{})
}

func (s *Session) testDevice() (authStep, error) {
	if s.nonInteractive || s.challengeHandler == nil {
		return authStep{}, errors.New("设备验证需要交互式登录")
	}
	var r struct {
		Code *int
		Data struct {
			authStepData
			Data string
		}
	}
	if err := s.passportJSON("auth/testDevice", nil, map[string]string{"action": "getQRCode"}, &r); err != nil {
		return authStep{}, err
	}
	if r.Code == nil || *r.Code != 0 {
		return authStep{}, errors.New("获取设备验证二维码失败")
	}
	if r.Data.NextService != "auth/testDevice" && r.Data.Data == "" && (r.Data.NextService != "" || r.Data.NextServiceList != nil) {
		return authStepFromData(r.Data.authStepData), nil
	}
	_, raw, ok := strings.Cut(r.Data.Data, ",")
	if !ok {
		raw = r.Data.Data
	}
	if len(raw) > 2<<20 {
		return authStep{}, errors.New("设备二维码过大")
	}
	image, err := base64.StdEncoding.DecodeString(raw)
	if err != nil || len(image) == 0 {
		return authStep{}, errors.New("设备二维码无效")
	}
	answer, err := s.challengeHandler.HandleCodeChallenge(authchallenge.CodeChallenge{Kind: "test-device", Image: image})
	if err != nil {
		return authStep{}, err
	}
	if len(answer.Code) != 6 || strings.Trim(answer.Code, "0123456789") != "" {
		return authStep{}, errors.New("设备验证码必须为六位数字")
	}
	return s.requestStep("auth/testDevice", nil, map[string]string{"action": "verify", "code": answer.Code})
}

func (s *Session) policyNotice(id string) (string, error) {
	q := WithSharedParams(url.Values{"policyId": {id}})
	req, err := http.NewRequestWithContext(s.ctx, http.MethodGet, s.baseURL+"/controller/v1/public/policyInfo?"+q.Encode(), nil)
	if err != nil {
		return "", err
	}
	s.setAuthJSONHeaders(req)
	resp, err := s.request(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	type effect struct {
		Args struct{ NoticeContent string }
	}
	var r struct {
		Code *int
		Data struct{ PrevEffect, Effect effect }
	}
	if resp.StatusCode != 200 || json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&r) != nil || r.Code == nil || *r.Code != 0 {
		return "", errors.New("无法读取网关策略告警")
	}
	if n := r.Data.PrevEffect.Args.NoticeContent; n != "" {
		return n, nil
	}
	return r.Data.Effect.Args.NoticeContent, nil
}
