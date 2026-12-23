package auth

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"
)

const weComCallback = "/passport/v1/auth/qywechat"

func TestWeComConfig(t *testing.T) {
	const gateway = "vpn.example:8443"
	const redirect = "https://" + gateway + weComCallback + "?sfDomain=office&extra=x%2By%26z"
	makeConfig := func(change map[string]any) json.RawMessage {
		p := map[string]any{"appid": "my-app", "agentid": "000123", "state": "a+b&x%20", "redirect_uri": redirect}
		for k, v := range change {
			p[k] = v
		}
		raw, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	global := providerConfigs{QyWechatQrcodeConf: makeConfig(map[string]any{"appid": "fallback"})}
	for _, tc := range []struct {
		name, problem string
		raw           json.RawMessage
	}{
		{"instance", "", makeConfig(nil)},
		{"global", "", json.RawMessage("null")},
		{"large_integer", "", makeConfig(map[string]any{"agentid": 10000000000000001})},
		{"malformed", "invalid_config", json.RawMessage("[]")},
		{"no_app", "missing_appid", makeConfig(map[string]any{"appid": ""})},
		{"no_agent", "missing_agentid", makeConfig(map[string]any{"agentid": nil})},
		{"float", "invalid_agentid", makeConfig(map[string]any{"agentid": 1.5})},
		{"no_state", "missing_state", makeConfig(map[string]any{"state": " "})},
		{"no_redirect", "missing_redirect", makeConfig(map[string]any{"redirect_uri": nil})},
		{"wrong_gateway", "redirect_gateway_mismatch", makeConfig(map[string]any{"redirect_uri": "https://other.example" + weComCallback})},
		{"http", "redirect_gateway_mismatch", makeConfig(map[string]any{"redirect_uri": strings.Replace(redirect, "https:", "http:", 1)})},
		{"port", "redirect_gateway_mismatch", makeConfig(map[string]any{"redirect_uri": strings.Replace(redirect, ":8443", "", 1)})},
		{"wrong_path", "redirect_path_mismatch", makeConfig(map[string]any{"redirect_uri": strings.Replace(redirect, "qywechat", "cas", 1)})},
		{"encoded_path", "redirect_path_mismatch", makeConfig(map[string]any{"redirect_uri": strings.Replace(redirect, "/auth/", "/auth%2F", 1)})},
		{"wrong_domain", "redirect_domain_mismatch", makeConfig(map[string]any{"redirect_uri": strings.Replace(redirect, "office", "other", 1)})},
		{"fragment", "invalid_redirect", makeConfig(map[string]any{"redirect_uri": redirect + "#x"})},
		{"unsafe_entry", "invalid_require_url", makeConfig(map[string]any{"require_url": "http://provider.example/"})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			i := AuthInfo{AuthType: "auth/qywechat", LoginDomain: "office", providerConfigs: providerConfigs{QyWechatQrcodeConf: tc.raw}}
			i.prepareProvider(gateway, global)
			err := i.ExternalLoginError()
			if i.providerProblem != tc.problem || (err != nil) != (tc.problem != "") {
				t.Fatalf("problem %q, want %q", i.providerProblem, tc.problem)
			}
			if err != nil {
				if i.LoginURL != "" || strings.Contains(err.Error(), gateway) {
					t.Fatal("invalid entry kept a URL or exposed gateway")
				}
				return
			}
			u, err := url.Parse(i.LoginURL)
			if err != nil {
				t.Fatal(err)
			}
			q := u.Query()
			app, agent := "my-app", "000123"
			if tc.name == "global" {
				app = "fallback"
			}
			if tc.name == "large_integer" {
				agent = "10000000000000001"
			}
			if q.Get("redirect_uri") != redirect || q.Get("appid") != app || q.Get("agentid") != agent || q.Get("state") != "a+b&x%20" {
				t.Fatal("incorrectly encoded or combined configuration")
			}
		})
	}
}

func TestWeComDirectEntry(t *testing.T) {
	for _, tc := range []struct{ login, problem string }{
		{"", "missing_config"},
		{"https://id.example/?state=valid", ""},
		{"https://id.example/", "missing_state"},
		{"https://id.example/?state=a&state=b", "invalid_login_url"},
		{"https://id.example/?state=a&redirect_uri=https://other.example/", "redirect_gateway_mismatch"},
	} {
		info := AuthInfo{AuthType: "auth/qywechat", LoginURL: tc.login}
		info.prepareProvider("gw.example", providerConfigs{})
		if info.providerProblem != tc.problem || (info.ExternalLoginError() == nil) != (tc.problem == "") {
			t.Fatal(info.providerProblem, tc.problem)
		}
	}
}

func TestWeComScanResult(t *testing.T) {
	const path = "/portal/qrcode_middle.html?"
	const good = "data=%7B%22ticket%22%3A%22t%22%7D&nextService=auth%2FauthCheck"
	for _, loc := range []string{path + good, "https://gw.example" + path + good, path + "ticket=t&nextService=auth%2FauthCheck"} {
		step, err := parsePortalStep(loc, "gw.example", true)
		if err != nil || step.Ticket != "t" || step.Service != "auth/authCheck" {
			t.Fatal("did not parse scan result")
		}
		if _, err := parsePortalStep(loc, "gw.example", false); err == nil {
			t.Fatal("scan result accepted for another method")
		}
	}
	for _, loc := range []string{
		"https://other.example" + path + good, "//other.example" + path + good, "https://gw.example:91" + path + good,
		path + good + "&type=common_error", path + good + "&ticket=other", path + good + "&data=other",
		path + "ticket=t&ticket=other", path + "data=invalid", path + "data=%7B%7D",
	} {
		if _, err := parsePortalStep(loc, "gw.example", true); err == nil {
			t.Error("accepted invalid scan result")
		}
	}
}
