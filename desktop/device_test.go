package main

import (
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/core"
)

func TestDeviceTrustConfirmationAndStates(t *testing.T) {
	app, c := startOverview(t)
	w := app.Surface("title:UnEasyConnect")
	var s *connection
	app.Post(func() {
		done := make(chan struct{})
		close(done)
		s = &connection{state: "已连接", protocol: "aTrust", listen: "127.0.0.1:1081", cancel: func() {}, done: done}
		s.trust = core.NewSignal(c.app, "untrusted")
		c.sessions[c.paths[1]] = s
		c.changes.Set(c.changes.GetUntracked() + 1)
	})
	w.WaitFor("text:信任当前设备", time.Second)
	w.Press("信任当前设备")
	w.Find("text:确认信任")
	w.Press("取消")
	w.Find("text:信任当前设备")
	w.Press("信任当前设备")
	w.Find("text:确认信任")
	if err := c.manager.TrustDevice(t.Context(), c.paths[1]); err == nil {
		t.Fatal("unsupported session accepted")
	}
	app.Post(func() { s.trust.Set("trusted") })
	w.Find("text:当前设备已受信任")
	app.Post(func() { s.trust.Set("") })
	w.WaitForGone("text:当前设备已受信任", time.Second)
	w.Press("断开连接")
	app.Post(func() { c.finished(c.paths[1], nil) })
	w.WaitForGone("text:正在断开", time.Second)
}
