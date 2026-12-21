package main

import (
	"testing"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
)

func TestMacWindowLifecycle(t *testing.T) {
	if nsgotest.Target() != "" {
		t.Skip("simulated macOS environment")
	}
	dir := t.TempDir()
	var c *controller
	app := nsgotest.StartApp(t, func(cx *core.Scope) { c = start(cx, dir) }, nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
	check := func(want int) {
		t.Helper()
		if c.openWindows != want {
			t.Fatalf("open windows = %d, want %d", c.openWindows, want)
		}
	}
	open := func(item string) {
		app.ClickTray("index:0", core.MouseButtonRight)
		app.ChoosePopup(item)
	}
	closeWithCommandW := func(title string) {
		t.Helper()
		window := app.Surface("title:" + title)
		window.Key("meta+w")
		requests := window.Window()
		if len(requests) == 0 || requests[len(requests)-1].Action != nsgotest.WindowClose {
			t.Fatalf("Command+W did not request closing %s: %v", title, requests)
		}
		// The simulator records performClose; supply the native close event.
		window.Close()
	}
	open("管理配置…")
	check(1)
	open("会话日志…")
	check(2)
	closeWithCommandW("会话日志")
	check(1)
	closeWithCommandW("UnEasyConnect")
	check(0)
	open("管理配置…")
	check(1)
	app.Surface("title:UnEasyConnect").Close()
	check(0)
}
