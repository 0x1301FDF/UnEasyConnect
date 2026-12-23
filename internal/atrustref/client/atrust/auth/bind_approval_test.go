package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"uneasyconnect/internal/atrustref/client/authchallenge"
	"uneasyconnect/internal/diagnostic"
)

func TestDeviceApplicationAfterRemoval(t *testing.T) {
	const reason = "工作电脑申请远程办公"
	var posts atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		var body struct{ UnbindList, Reason string }
		if req.Method != "POST" || req.URL.Path != "/passport/v1/auth/bindAuthDevice" || json.NewDecoder(req.Body).Decode(&body) != nil {
			t.Error("invalid request")
			return
		}
		switch posts.Add(1) {
		case 1:
			if body.UnbindList != "[]" || body.Reason != "" {
				t.Error("unexpected initial action")
			}
			fmt.Fprint(w, `{"code":0,"data":{"bindStatus":1,"curBindNum":1,"bindNumLimit":1,"trustedDeviceList":[{"id":"private-id"}]}}`)
		case 2:
			if body.UnbindList != `["private-id"]` || body.Reason != "" {
				t.Error("wrong unbind request")
			}
			fmt.Fprint(w, `{"code":75500500,"data":{"bindStatus":3,"tips":"办公电脑","lastApplyInfo":{"reason":"private-history"}}}`)
		case 3:
			if body.UnbindList != "[]" || body.Reason != reason {
				t.Error("replayed removal or incorrect reason")
			}
			fmt.Fprint(w, `{"code":75500501,"message":"private-message","data":{"nextService":"auth/bindAuthDevice","lastApplyInfo":{"status":1}}}`)
		default:
			t.Error("replayed action")
		}
	}))
	defer server.Close()
	s := newTLSTestSession(server)
	defer s.Close()
	s.ctx = diagnostic.Start(diagnostic.WithSink(t.Context(), func(line string) {
		if strings.Contains(line, "private-") || strings.Contains(line, reason) {
			t.Error("private data in debug trace")
		}
	}), "atrust")
	prompts := 0
	s.challengeHandler = authchallenge.HandlerFuncs{Code: func(ch authchallenge.CodeChallenge) (authchallenge.CodeResponse, error) {
		prompts++
		if prompts == 1 && ch.Kind == authchallenge.CodeDevice {
			return authchallenge.CodeResponse{Code: "1"}, nil
		}
		if prompts != 2 || ch.Kind != authchallenge.CodeDeviceApply || !strings.Contains(ch.Message, "办公电脑") || strings.Contains(ch.Message, "private-") {
			t.Fatal("unexpected application prompt")
		}
		return authchallenge.CodeResponse{Code: " " + reason + " "}, nil
	}}
	err := s.continueAuth(authStep{Service: "auth/bindAuthDevice"})
	if err == nil || !strings.Contains(err.Error(), "等待") || strings.Contains(err.Error(), "private-") || posts.Load() != 3 || prompts != 2 {
		t.Fatal(err, posts.Load(), prompts)
	}
}

func TestDeviceApplicationStatus(t *testing.T) {
	const apply = `{"code":0,"data":{"bindStatus":3,"lastApplyInfo":{"reason":"never-reuse"}}}`
	const reason = "这是一台办公终端"
	for _, tc := range []struct {
		name, first, answer, second, want string
	}{
		{"pending", `{"code":0,"data":{"bindStatus":2}}`, "", "", "等待"},
		{"approved", `{"code":0,"data":{"bindStatus":2,"lastApplyInfo":{"status":2}}}`, "", "", "已通过"},
		{"rejected", `{"code":75500501,"data":{"lastApplyInfo":{"status":3}}}`, "", "", "驳回"},
		{"non-interactive", apply, "", "", "手动连接"},
		{"cancel", apply, "/cancel", "", "canceled"},
		{"too-short", apply, " 1234 ", "", "申请理由"},
		{"too-long", apply, strings.Repeat("🚀", 513), "", "申请理由"},
		{"repeated", apply, reason, apply, "再次要求"},
		{"failed", apply, reason, `{"code":999,"message":"never-leak"}`, "999"},
		{"unknown-result", apply, reason, "{", "结果未知"},
		{"continue", `{"code":75500500}`, reason, `{"code":0,"data":{"nextService":"auth/sms"}}`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var posts atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var body struct{ UnbindList, Reason string }
				if json.NewDecoder(r.Body).Decode(&body) != nil || body.UnbindList != "[]" {
					t.Error("unexpected unbind")
				}
				switch posts.Add(1) {
				case 1:
					if body.Reason != "" {
						t.Error("reason on initial request")
					}
					fmt.Fprint(w, tc.first)
				case 2:
					if tc.second == "" || body.Reason != reason {
						t.Error("unexpected submission")
					}
					fmt.Fprint(w, tc.second)
				default:
					t.Error("replayed application")
				}
			}))
			defer server.Close()
			s := newTLSTestSession(server)
			defer s.Close()
			s.nonInteractive = tc.name == "non-interactive"
			called := false
			s.challengeHandler = authchallenge.HandlerFuncs{Code: func(ch authchallenge.CodeChallenge) (authchallenge.CodeResponse, error) {
				if called || tc.answer == "" || ch.Kind != authchallenge.CodeDeviceApply || strings.Contains(ch.Message, "never-") {
					t.Fatal("unexpected prompt")
				}
				called = true
				if tc.answer == "/cancel" {
					return authchallenge.CodeResponse{}, context.Canceled
				}
				return authchallenge.CodeResponse{Code: tc.answer}, nil
			}}
			step, err := s.bindAuthDevice()
			if tc.want == "" {
				if err != nil || step.Service != "auth/sms" {
					t.Fatal(err, step.Service)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "never-") {
				t.Fatal(err)
			}
			if tc.name == "cancel" && !errors.Is(err, context.Canceled) {
				t.Fatal("cancellation lost")
			}
			if (posts.Load() == 2) != (tc.second != "") || called != (tc.answer != "") {
				t.Fatal(posts.Load(), called)
			}
		})
	}
}
