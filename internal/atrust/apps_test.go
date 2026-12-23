package atrust

import "testing"

func TestApplicationLinks(t *testing.T) {
	apps, err := parseApplications([]byte(`{"data":{"appList":{"data":{"appInfo":[{"apps":[
 {"accessModel":"WEB","name":"A","accessAddress":"https://example.test/path?private=t#secret"},
 {"accessModel":"WEB","accessAddress":"javascript:alert(1)"},
 {"accessModel":"L3VPN","extendModel":"VDI","accessAddress":"https://example.test/"},
 {"accessModel":"WEB","accessAddress":"https://user@elsewhere.test/"}]}]}}}}`))
	if err != nil || len(apps) != 4 || apps[0].Address != "https://example.test/path" || apps[2].Extension != "VDI" {
		t.Fatal(err, apps)
	}
	for _, a := range apps[1:] {
		if a.Address != "" {
			t.Fatal(a)
		}
	}
}
