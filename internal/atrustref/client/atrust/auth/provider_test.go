package auth

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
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
