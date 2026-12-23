package auth

import (
	"context"
	"errors"
	"testing"

	"uneasyconnect/internal/atrustref/client/authchallenge"
)

func TestSMSPhone(t *testing.T) {
	for input, want := range map[string]string{
		"13812345678":        "86-13812345678",
		"+8613812345678":     "86-13812345678",
		"8613812345678":      "86-13812345678",
		"86-13812345678":     "86-13812345678",
		"+852-12345678":      "852-12345678",
		"12345678":           "12345678",
		"+14155552671":       "+14155552671",
		"":                   "",
		"1-":                 "",
		"-123456":            "",
		"86--13812345678":    "",
		"++8613812345678":    "",
		"0-123456":           "",
		"13812345678@domain": "",
		"1234512345123456":   "",
	} {
		got, err := SMSPhone(input)
		if got != want || (err != nil) != (want == "") {
			t.Errorf("SMSPhone(%q)=%q, %v", input, got, err)
		}
	}
}

func TestSecondarySelection(t *testing.T) {
	data := authStepData{NextService: "auth/token", SubType: "totp", TaskID: "task", NextServiceList: []authServiceInfo{
		{AuthType: "auth/token", SubType: "radiusToken", AuthID: "r"},
		{AuthType: "auth/token", SubType: "totp", AuthID: "t"},
		{AuthType: "auth/sms", AuthID: "s"},
		{AuthType: "auth/cert", AuthID: "unknown"},
	}}
	step := authStepFromData(data)
	if step.Service != "auth/totp" || step.AuthID != "t" {
		t.Fatal(step)
	}
	s := Session{nonInteractive: true}
	if _, err := s.chooseSecondary(step); err == nil {
		t.Fatal("background selection")
	}
	s.nonInteractive = false
	for _, answer := range []string{"3", "4", "cancel"} {
		s.challengeHandler = authchallenge.HandlerFuncs{Code: func(ch authchallenge.CodeChallenge) (authchallenge.CodeResponse, error) {
			if len(ch.Choices) != 3 || ch.Kind != authchallenge.CodeSecondary {
				t.Fatal(ch)
			}
			if answer == "cancel" {
				return authchallenge.CodeResponse{}, context.Canceled
			}
			return authchallenge.CodeResponse{Code: answer}, nil
		}}
		got, err := s.chooseSecondary(step)
		switch answer {
		case "3":
			if err != nil || got.Service != "auth/sms" || got.AuthID != "s" || got.TaskID != "task" || got.SMSMode != smsWithAuthID {
				t.Fatal(got, err)
			}
		case "4":
			if err == nil {
				t.Fatal("invalid selection")
			}
		case "cancel":
			if !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
		}
	}
}

func TestTokenVariants(t *testing.T) {
	for _, tc := range []struct {
		data authStepData
		want string
	}{
		{authStepData{NextService: "auth/token"}, "auth/radius"},
		{authStepData{NextService: "auth/token", SubType: "radius"}, "auth/token"},
		{authStepData{NextService: "auth/token", SubType: "https", NextServiceList: []authServiceInfo{{AuthType: "auth/token", SubType: "totp"}}}, "auth/https"},
		{authStepData{NextService: "auth/token", NextServiceList: []authServiceInfo{{AuthType: "auth/token", SubType: "radiusToken"}}}, "auth/radius"},
		{authStepData{NextService: "auth/token", NextServiceList: []authServiceInfo{{AuthType: "auth/token", SubType: "unknown"}}}, "auth/token"},
		{authStepData{NextServiceList: []authServiceInfo{{AuthID: "legacy"}}}, "auth/sms"},
	} {
		if got := authStepFromData(tc.data); got.Service != tc.want {
			t.Fatal(got, tc.want)
		}
	}
}
