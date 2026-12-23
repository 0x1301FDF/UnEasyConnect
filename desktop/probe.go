package main

import (
	"context"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/desktop"
)

func (c *controller) probeGateway() {
	if c.locked() || c.path == "" || !c.prepareEditor() {
		return
	}
	path := c.path
	probe, err := c.file.PrepareSourceProbe(path, c.confirmSource)
	if err != nil {
		c.notice.Set(err.Error())
		return
	}
	var w *core.Window
	w = c.openWindow(desktop.WindowOptions{Title: "网关检测 · " + c.name(c.path), Width: 500, Height: 362, Constraints: desktop.WindowConstraints{MinWidth: 380, MinHeight: 240}}, func(cx *core.Scope) core.Node {
		ctx, cancel := context.WithCancel(context.Background())
		cx.Cleanup(cancel)
		closeWindow := func() { w.Close() }
		cx.OnKeyWith("escape", core.KeyOptions{When: core.KeyAlways}, closeWindow)
		result := core.NewSignal(cx, "正在读取网关登录信息…")
		go func() {
			summary, err := probe(c.reportContext(ctx, path))
			if err != nil {
				summary = "检测失败\n" + primaryError(err)
			}
			c.app.Post(func() {
				if ctx.Err() == nil {
					result.Set(summary)
				}
			})
		}()
		return box("flex-1 bg-background p-5 gap-4",
			text("网关检测", "text-lg font-semibold"),
			core.Scroll{Class: "flex-1", Children: []core.Node{core.Text{TestID: "检测结果", ContentFunc: result.Get, Class: "text-sm", Selectable: core.SelectableOn}}},
			box("flex-row justify-end gap-2", button("日志", false, nil, func() { c.showLogs(path) }), button("关闭", true, nil, closeWindow)))
	})
}
