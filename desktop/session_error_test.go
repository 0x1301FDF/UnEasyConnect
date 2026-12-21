package main

import (
	"errors"
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
)

func TestSessionErrorDetails(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("uses in-process sessions")
	}
	dir := t.TempDir()
	var c *controller
	app := nsgotest.StartApp(t, func(cx *core.Scope) {
		c = start(cx, dir)
		c.sessions["office.yaml"] = &connection{state: "重连中", wasReady: true}
		c.finished("office.yaml", errors.Join(errors.New("主错误"), errors.New("清理错误")))
	}, nsgotest.Storage(map[string]string{}), nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
	alert := app.Surface("title:连接提示 · office")
	alert.Find("text:异常断开")
	alert.Find("text:主错误")
	if c.openWindows != 2 {
		t.Fatal("expected only settings and error dialog")
	}
	alert.Press("显示详细日志")
	logs := app.Surface("title:会话日志 · office")
	logs.Find("text:清理错误")
	logs.Find("text:连接结束 · 异常断开")
	app.WaitUntil(time.Second, func() bool { return c.openWindows == 2 && len(c.errorWindows) == 0 })
}

func TestPrimaryError(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string
	}{
		{errors.New("主错误\n附加信息"), "主错误"},
		{errors.Join(errors.New("主错误"), &net.OpError{Err: syscall.ECONNREFUSED}), "主错误"},
		{&net.OpError{Err: syscall.EADDRINUSE}, "本地端口已被占用，请更换监听端口。"},
		{errors.New("VPN rejected username/password authentication"), "网关拒绝了登录请求，请检查用户名和密码。"},
	} {
		if got := primaryError(tc.err); got != tc.want {
			t.Errorf("got %q, want %q", got, tc.want)
		}
	}
}
