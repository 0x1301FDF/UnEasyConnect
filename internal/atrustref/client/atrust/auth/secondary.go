package auth

import (
	"fmt"
	"strconv"
	"strings"

	"uneasyconnect/internal/atrustref/client/authchallenge"
)

func tokenService(subtype string) string {
	switch subtype {
	case "https":
		return "auth/https"
	case "totp":
		return "auth/totp"
	case "", "radiusToken":
		return "auth/radius"
	default:
		return "auth/token"
	}
}

func secondaryName(service string) string {
	switch service {
	case "auth/secondaryCert":
		return "客户端证书"
	case "auth/https":
		return "自定义令牌"
	case "auth/sms":
		return "短信验证码"
	case "auth/totp":
		return "TOTP 动态口令"
	case "auth/radius":
		return "RADIUS 口令"
	}
	return ""
}

// Only offer methods we can address individually. In particular, never
// initiate an SMS just because it appeared first in the list.
func (s *Session) chooseSecondary(step authStep) (authStep, error) {
	var choices []authStep
	var labels []string
	seen := map[string]bool{}
	for _, item := range step.Options {
		if item.AuthType == "" || item.AuthID == "" || seen[item.AuthID] {
			continue
		}
		candidate := authStepFromData(authStepData{NextServiceList: []authServiceInfo{item}, TaskID: step.TaskID})
		if item.AuthID == step.AuthID {
			candidate = step
			candidate.Options = nil
		}
		candidate.ActionType = step.ActionType
		label := secondaryName(candidate.Service)
		if label == "" {
			continue
		}
		seen[item.AuthID] = true
		if item.AuthName != "" {
			label += " (" + item.AuthName + ")"
		}
		choices = append(choices, candidate)
		labels = append(labels, label)
	}
	if len(choices) < 2 {
		return step, nil
	}
	if s.nonInteractive || s.challengeHandler == nil {
		return authStep{}, fmt.Errorf("aTrust 有多种二次认证方式，请手动连接")
	}
	response, err := s.challengeHandler.HandleCodeChallenge(authchallenge.CodeChallenge{Kind: authchallenge.CodeSecondary, Choices: labels, Required: 1})
	if err != nil {
		return authStep{}, err
	}
	n, err := strconv.Atoi(strings.TrimSpace(response.Code))
	if err != nil || n < 1 || n > len(choices) {
		return authStep{}, fmt.Errorf("二次认证方式选择无效")
	}
	return choices[n-1], nil
}
