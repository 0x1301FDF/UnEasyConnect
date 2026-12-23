package main

import (
	"strings"
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
)

func TestCopyReport(t *testing.T) {
	dir := t.TempDir()
	var c *controller
	opts := []nsgotest.Option{nsgotest.Storage(map[string]string{})}
	if nsgotest.Target() == "" {
		opts = append(opts, nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
	}
	app := nsgotest.StartApp(t, func(cx *core.Scope) {
		c = start(cx, dir)
		c.log("office.yaml", "[DEBUG] private-error")
		c.recordReport("other.yaml", "other session")
		c.recordReport("office.yaml", "[DEBUG] example")
		c.showLogs("office.yaml")
	}, opts...)
	win := app.Surface("title:会话日志 · office")
	win.Press("DEBUG")
	win.Find("text:[DEBUG] example")
	win.Press("复制报障日志")
	win.Find("text:已复制 DEBUG 日志")
	var got string
	app.Post(func() { c.app.ReadClipboard(func(s string) { got = s }) })
	app.Advance(50 * time.Millisecond)
	if got != "[DEBUG] example" || strings.Contains(got, "private") {
		t.Fatal(got)
	}
}
