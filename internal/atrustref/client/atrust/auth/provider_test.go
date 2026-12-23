package auth

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"uneasyconnect/internal/atrustref/client/authchallenge"
	"uneasyconnect/internal/browserlogin"
)

func TestScanConfigurations(t *testing.T) {
	const host = "gw.example:8443"
	for _, tc := range []struct {
		label, kind, field, options, mode, problem string
	}{
		{"new", "dingtalk", "dingTalk", `"supportNewAPI":true,"appKey":"key","corpId":"corp"`, "ding_new", ""},
		{"new_over_old", "dingtalk", "dingTalk", `"supportNewAPI":1,"appKey":"key","corpId":"corp","appid":"old","require_url":"https://id.example/"`, "ding_new", ""},
		{"legacy", "dingtalk", "dingTalk", `"supportNewAPI":false,"appid":"app","require_url":"https://oapi.dingtalk.com/connect/oauth2/sns_authorize"`, "ding_legacy", ""},
		{"no_corp", "dingtalk", "dingTalk", `"appKey":"key","supportNewAPI":"1"`, "manual", "missing_corpid"},
		{"feishu", "feishu", "feishu", `"appid":"app","require_url":"https://passport.feishu.cn/suite/passport/oauth/authorize"`, "feishu", ""},
		{"no_app", "feishu", "feishu", `"require_url":"https://id.example/"`, "manual", "missing_appid"},
		{"gov", "govDingtalk", "govDingTalk", `"client_id":"app","require_url":"https://login-pro.ding.zj.gov.cn/oauth2/auth.htm","embedMode":1`, "gov", ""},
		{"gov_bool", "govDingtalk", "govDingTalk", `"client_id":"app","require_url":"https://login.dg-work.cn/oauth2/auth.htm","embedMode":true`, "gov", ""},
		{"custom", "govDingtalk", "govDingTalk", `"client_id":"app","require_url":"https://example.org/oauth2/auth.htm","embedMode":"true"`, "manual", ""},
	} {
		t.Run(tc.label, func(t *testing.T) {
			redirect := "https://" + host + "/passport/v1/auth/" + tc.kind + "?sfDomain=office&extra=x%2By"
			field := tc.field + "QrcodeConf"
			raw := fmt.Sprintf(`{"state":"s+&","redirect_uri":%q,%s}`, url.QueryEscape(redirect), tc.options)
			var defaults providerConfigs
			if err := json.Unmarshal([]byte(`{"`+field+`":`+raw+`}`), &defaults); err != nil {
				t.Fatal(err)
			}
			for _, source := range []string{"instance", "global"} {
				conf := raw
				if source == "global" {
					conf = "null"
				}
				var info AuthInfo
				if err := json.Unmarshal([]byte(fmt.Sprintf(`{"authType":"auth/%s","loginUrl":"http://bad.example/","loginDomain":"office","%s":%s}`, tc.kind, field, conf)), &info); err != nil {
					t.Fatal(err)
				}
				info.prepareProvider(host, defaults)
				if info.providerSource != source || info.providerProblem != tc.problem || info.scan.Mode != tc.mode || (info.ExternalLoginError() != nil) != (tc.problem != "") {
					t.Fatalf("source=%s problem=%s mode=%s", info.providerSource, info.providerProblem, info.scan.Mode)
				}
				if tc.problem != "" {
					continue
				}
				u, err := url.Parse(info.LoginURL)
				if err != nil {
					t.Fatal(err)
				}
				q := u.Query()
				if q.Get("state") != "s+&" || q.Get("redirect_uri") != redirect {
					t.Fatal("state or redirect double encoded")
				}
				if tc.mode == "ding_new" && (u.Host != "login.dingtalk.com" || q.Get("client_id") != "key" || q.Get("corpId") != "corp" || q.Get("scope") != "openid corpid" || q.Get("prompt") != "consent" || q.Has("appid")) {
					t.Fatal("wrong DingTalk API")
				}
				info.LoginURL = ""
				b, _ := json.Marshal(info)
				if strings.Contains(string(b), "redirect_uri") || strings.Contains(string(b), "QrcodeConf") {
					t.Fatal("probe leaked configuration")
				}
			}
		})
	}
	if qrTimeout(json.RawMessage(`"12"`)) != 12*time.Second || qrTimeout(json.RawMessage("30")) != 30*time.Second || qrTimeout(json.RawMessage("-1")) != 0 {
		t.Fatal("invalid QR lifetime")
	}
}

func TestRelativeOAuthEntry(t *testing.T) {
	for _, path := range []string{"/passport/v1/public/oauth2Getcode?state=one", "/passport/v2/public/oauth2Getcode?state=one", "//other.example/", "/other", "/passport/v1/public/oauth2Getcode/../bad", "/passport/v1/public/oauth2Getcode#fragment", "/passport/v1/public/oauth2Getcode%2Fother"} {
		info := AuthInfo{AuthType: "auth/oauth2", LoginURL: path}
		info.prepareProvider("gw.example:8443", providerConfigs{})
		if strings.HasSuffix(path, "?state=one") {
			if info.ExternalLoginError() != nil || info.LoginURL != "https://gw.example:8443"+path {
				t.Fatal("relative OAuth entry lost")
			}
		} else if info.ExternalLoginError() == nil {
			t.Fatal("accepted unknown relative entry")
		}
	}
}

func TestPortalStepFields(t *testing.T) {
	location := "https://gw.example/portal/shortcut.html?data=" + url.QueryEscape(`{"ticket":"ticket"}`) + "&nextService=auth%2FauthCheck"
	step, err := parsePortalStep(location, "gw.example", false)
	if err != nil || step.Service != "auth/authCheck" || step.Ticket != "ticket" {
		t.Fatal("missed top-level next service")
	}
	for _, extra := range []string{"&nextService=other", "&error=denied", "&type=common_error"} {
		if _, err := parsePortalStep(location+extra, "gw.example", false); err == nil {
			t.Fatal("conflicting callback")
		}
	}
}

func TestDingTalkDirectCallback(t *testing.T) {
	const path = "/passport/v1/auth/dingtalk"
	var submissions atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case path:
			q := r.URL.Query()
			if q.Get("authCode") != "sample" || q.Get("supportNewAPI") != "1" || q.Get("state") != "s" {
				t.Error("wrong DingTalk callback")
			}
			w.Header().Set("Location", "/portal/qrcode_middle.html?nextService=auth%2Ftoken&subtype=https&authId=a&taskId=t")
			w.WriteHeader(http.StatusFound)
		case "/passport/v1/public/authConfig":
			fmt.Fprint(w, `{"code":0}`)
		case "/passport/v1/auth/token":
			var body map[string]string
			if json.NewDecoder(r.Body).Decode(&body) != nil || body["authId"] != "a" || body["taskId"] != "t" || body["code"] != "example" {
				t.Error("incorrect secondary authentication")
			}
			submissions.Add(1)
			fmt.Fprint(w, `{"code":0}`)
		default:
			t.Error("unexpected gateway request", r.URL.Path)
		}
	}))
	defer srv.Close()
	s := newTLSTestSession(srv)
	defer s.Close()
	info := AuthInfo{AuthType: "auth/dingtalk", LoginURL: browserlogin.DingTalkURL + "?client_id=app&scope=openid&response_type=code&state=s&redirect_uri=" + url.QueryEscape(srv.URL+path)}
	info.prepareProvider(s.baseHost, providerConfigs{})
	s.challengeHandler = authchallenge.HandlerFuncs{
		ExternalLogin: func(ch authchallenge.ExternalLoginChallenge) (authchallenge.ExternalLoginResponse, error) {
			return authchallenge.ExternalLoginResponse{CallbackURL: srv.URL + path + "?authCode=sample&state=s"}, nil
		},
		Code: func(ch authchallenge.CodeChallenge) (authchallenge.CodeResponse, error) {
			if ch.Kind != authchallenge.CodeCustomToken {
				t.Fatalf("unexpected challenge %s", ch.Kind)
			}
			return authchallenge.CodeResponse{Code: "example"}, nil
		},
	}
	if err := (ProviderLogin{Kind: info.AuthType}).login(s, info); err != nil {
		t.Fatal(err)
	}
	if err := s.continueAuth(s.nextStep); err != nil || submissions.Load() != 1 {
		t.Fatal("missing token submission", err)
	}
}

func TestPortalStepSecondary(t *testing.T) {
	for _, page := range []string{"shortcut", "qrcode_middle"} {
		t.Run(page, func(t *testing.T) {
			const ticket = `{"ticket":"example"}`
			parse := func(data, fields string) (authStep, error) {
				location := "https://gw.example/portal/" + page + ".html?data=" + url.QueryEscape(data) + "&nextService=auth%2Ftoken&" + fields
				return parsePortalStep(location, "gw.example", page == "qrcode_middle")
			}
			for _, key := range []string{"subtype", "subType"} {
				for _, kind := range []string{"totp", "https"} {
					step, err := parse(ticket, key+"="+kind+"&authId=a&taskId=t&actionType=prevEffect")
					if err != nil || step.Service != "auth/"+kind || step.AuthID != "a" || step.TaskID != "t" || step.ActionType != "prevEffect" {
						t.Errorf("%s=%s gave service %q, IDs %q/%q, action %q, err %v", key, kind, step.Service, step.AuthID, step.TaskID, step.ActionType, err)
					}
				}
			}
			options := url.QueryEscape(`[{"authType":"auth/token","subType":"totp","authId":"a"},{"authType":"auth/sms","authId":"b"}]`)
			step, err := parse(`{"params":{"taskId":"t"}}`, "authId=a&nextServiceList="+options)
			if err != nil || step.Service != "auth/totp" || step.TaskID != "t" || len(step.Options) != 2 {
				t.Fatal("lost secondary authentication options", err)
			}
			step, err = parse(`{"subtype":"totp"}`, "subtype=totp&subType=totp")
			if err != nil || step.Service != "auth/totp" {
				t.Fatal("identical subtype fields rejected", err)
			}
			for _, conflict := range []struct{ data, fields string }{
				{ticket, "subtype=totp&subType=https"},
				{ticket, "subtype=totp&subtype=totp"},
				{`{"subType":"https"}`, "subtype=totp"},
				{`{"authId":"a"}`, "authId=b"},
				{`{"params":{"taskId":"t"}}`, "taskId=other"},
				{ticket, "nextServiceList=invalid"},
				{ticket, "nextServiceList=" + options + "&nextServiceList=" + options},
				{`{"nextServiceList":[{"authId":"other"}]}`, "nextServiceList=" + options},
			} {
				if _, err := parse(conflict.data, conflict.fields); err == nil {
					t.Errorf("accepted conflicting fields %s", conflict.fields)
				}
			}
		})
	}
}

func TestPolicyNoticeMatchesAction(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/controller/v1/public/policyInfo" {
			t.Error(r.URL.Path)
		}
		fmt.Fprint(w, `{"code":0,"data":{"effect":{"args":{"noticeContent":"current"}},"prevEffect":{"args":{"noticeContent":"before"}}}}`)
	}))
	defer srv.Close()
	s := newTLSTestSession(srv)
	defer s.Close()
	for phase, want := range map[string]string{"effect": "current", "prevEffect": "before", "": "before", "invalid": ""} {
		got, err := s.policyNotice("p", phase)
		if got != want || (err != nil) != (phase == "invalid") {
			t.Fatal("displayed wrong policy", phase)
		}
	}
}
