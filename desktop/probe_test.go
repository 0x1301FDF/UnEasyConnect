package main

import (
	"fmt"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestProbeUnsavedProfile(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("in-process editor")
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/passport/v1/public/authConfig" {
			t.Error("unexpected request")
		}
		fmt.Fprint(w, `{"code":0,"data":{"authServerInfoList":[{"authType":"auth/smsCheckCode","loginDomain":"mobile"}]}}`)
	}))
	defer srv.Close()
	dir := t.TempDir()
	app := nsgotest.StartApp(t, func(cx *core.Scope) { start(cx, dir) }, nsgotest.Storage(map[string]string{}), nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
	w := app.Surface("title:UnEasyConnect")
	w.Press("id:添加配置")
	w.Type("id:配置名称", "office")
	w.Press("确定")
	w.Press("aTrust")
	w.Type("id:网关地址", srv.URL)
	w.Press("高级设置")
	w.Press("id:忽略网关证书错误")
	w.Press("检测网关")
	result := app.Surface("title:网关检测 · office")
	result.WaitForGone("text:正在读取网关登录信息…", 3*time.Second)
	if !strings.Contains(result.Dump(), "手机号短信") {
		t.Fatal(result.Dump())
	}
	result.Press("关闭")
	if _, err := os.Stat(filepath.Join(dir, "office.yaml")); !os.IsNotExist(err) {
		t.Fatal("probe saved credentials")
	}
}
