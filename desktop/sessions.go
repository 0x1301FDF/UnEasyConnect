package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/desktop"
	"uneasyconnect/desktop/internal/elevate"
	"uneasyconnect/internal/easyconnect"
)

// The app thread owns the map and all connection display state.
type connection struct {
	state, listen string
	wasReady      bool
	cancel        context.CancelFunc
	done          chan struct{}
}

func (c *controller) active() bool { return c.status.Get() != "未连接" }
func (c *controller) updateStatus() {
	ready := 0
	for _, s := range c.sessions {
		if s.state == "已连接" {
			ready++
		}
	}
	status := "未连接"
	if ready > 0 {
		status = fmt.Sprintf("已连接 %d 个 VPN", ready)
	} else if len(c.sessions) > 0 {
		status = fmt.Sprintf("%d 个会话处理中", len(c.sessions))
	}
	c.status.Set(status)
	c.changes.Set(c.changes.GetUntracked() + 1)
}

func (c *controller) stop(path string) {
	if s := c.sessions[path]; s != nil {
		s.state = "正在断开"
		s.cancel()
		c.updateStatus()
	}
}
func (c *controller) stopAll() []chan struct{} {
	var done []chan struct{}
	for path, s := range c.sessions {
		c.stop(path)
		done = append(done, s.done)
	}
	return done
}

func (c *controller) connect(path string) {
	if c.quitting || c.sessions[path] != nil || path == "" || (path == c.path && c.dirty) {
		return
	}
	c.closeSessionError(path)
	ctx, cancel := context.WithCancel(context.Background())
	s := &connection{state: "连接中", cancel: cancel, done: make(chan struct{})}
	c.sessions[path] = s
	c.updateStatus()
	c.log(path, "========== 开始连接 ==========")
	go func() {
		defer close(s.done)
		defer cancel()
		err := c.manager.Connect(ctx, path, sessionWriter{c, path}, func(ready bool, listen string) {
			c.app.Post(func() {
				if c.sessions[path] != s || s.state == "正在断开" {
					return
				}
				s.state, s.listen = "重连中", ""
				if ready {
					s.wasReady = true
					s.state, s.listen = "已连接", listen
				}
				c.updateStatus()
			})
		})
		c.app.Post(func() {
			if c.sessions[path] == s {
				c.finished(path, err)
			}
		})
	}()
}

func (c *controller) finished(path string, err error) {
	s := c.sessions[path]
	if errors.Is(err, elevate.ErrCanceled) {
		c.log(path, err.Error())
		s.state = "正在断开"
		err = nil
	}
	delete(c.sessions, path)
	removing := c.pendingDelete == path
	if removing {
		c.pendingDelete = ""
	}
	c.updateStatus()
	// One pair of markers spans all automatic retries of this session.
	_, registration := errors.AsType[easyconnect.HIDRegistrationStatus](err)
	if err != nil {
		c.log(path, err.Error())
	}
	reason := "已断开"
	switch {
	case registration:
		reason = "设备登记"
	case err != nil && s.state == "正在断开":
		reason = "断开时出错"
	case err != nil && s.wasReady:
		reason = "异常断开"
	case err != nil:
		reason = "连接失败"
	case s.state == "正在断开" && !s.wasReady:
		reason = "已取消连接"
	case s.state == "正在断开":
		reason = "主动断开"
	}
	c.log(path, "========== 连接结束 · "+reason+" ==========")
	if err != nil {
		if removing {
			c.notice.Set("删除失败：" + err.Error())
			c.open()
		} else if !registration {
			c.showSessionError(path, reason, primaryError(err))
		}
		return
	}
	if removing {
		c.remove(path)
	}
}

type sessionWriter struct {
	c    *controller
	path string
}

func (w sessionWriter) Write(b []byte) (int, error) {
	line := strings.TrimSpace(string(b))
	w.c.app.Post(func() { w.c.log(w.path, line) })
	return len(b), nil
}

func (c *controller) log(path, line string) {
	entry := time.Now().Format("15:04:05") + "  [" + c.name(path) + "] " + line
	appendEntry := func(old string) string {
		if old != "" {
			old += "\n"
		}
		lines := strings.Split(old+entry, "\n")
		return strings.Join(lines[max(0, len(lines)-100):], "\n")
	}
	c.history[path] = appendEntry(c.history[path])
	c.logs.Set(appendEntry(c.logs.GetUntracked()))
}

func (c *controller) openLogs() { c.showLogs("") }
func (c *controller) showLogs(path string) {
	title := "会话日志"
	if path != "" {
		title += " · " + c.name(path)
	}
	c.openWindow(desktop.WindowOptions{Key: "logs" + path, Title: title, Width: 680, Height: 420}, func(cx *core.Scope) core.Node {
		scroll := &core.Ref{}
		content := core.NewMemo(cx, func() string {
			log := c.logs.Get()
			if path != "" {
				log = c.history[path]
			}
			if log == "" {
				return "暂无会话记录"
			}
			return log
		})
		cx.Effect(func() {
			content.Get()
			// Scroll after the updated text has been laid out.
			cx.RequestAnimationFrame(func(time.Time) { scroll.ScrollToEnd(false) })
		})
		return core.Scroll{
			Ref: scroll, TestID: "session-logs", Class: "flex-1 bg-background p-5",
			Children: []core.Node{core.Text{Class: "text-sm", ContentFunc: content.Get, Selectable: core.SelectableOn}},
		}
	})
}

func (c *controller) sessionHeader(cx *core.Scope) core.Node {
	c.changes.Get()
	path := c.path
	row := box("flex-row gap-2 items-center", text(c.name(path), "flex-1 text-xl font-bold"))
	if s := c.sessions[path]; s != nil {
		if addr := s.listen; addr != "" {
			row.Children = append(row.Children, button(addr+" · 复制", false, nil, func() { cx.SetClipboard(addr) }))
		}
		row.Children = append(row.Children, text(s.state, "text-sm text-text-muted"))
	}
	row.Children = append(row.Children, button("日志", false, nil, func() { c.showLogs(path) }))
	if s := c.sessions[path]; s != nil {
		row.Children = append(row.Children, button("断开连接", false, func() bool { c.changes.Get(); return s.state == "正在断开" }, func() { c.stop(path) }))
	} else {
		row.Children = append(row.Children, button("连接", true, func() bool { c.notice.Get(); return c.dirty || c.file.Path == "" }, func() { c.connect(path) }))
	}
	return row
}

// Independent controls for Linux desktops without a tray host.
func (c *controller) openSession() {
	c.openWindow(desktop.WindowOptions{Key: "session", Title: "VPN 连接", Width: 360, Height: 420}, func(*core.Scope) core.Node {
		return box("flex-1 gap-4 bg-background p-5", core.Text{ContentFunc: c.status.Get, Class: "font-semibold"},
			core.Dynamic(func(*core.Scope) core.Node {
				c.refresh.Get()
				c.changes.Get()
				c.notice.Get()
				list := box("gap-2")
				for _, path := range c.paths {
					if s := c.sessions[path]; s != nil {
						list.Children = append(list.Children, button("断开 "+c.name(path)+" · "+s.state, false, func() bool { return s.state == "正在断开" }, func() { c.stop(path) }))
					} else if path != c.path || !c.dirty {
						list.Children = append(list.Children, button("连接 "+c.name(path), true, nil, func() { c.connect(path) }))
					}
				}
				return core.Scroll{Class: "flex-1", Children: []core.Node{list}}
			}), button("全部断开", false, func() bool { return !c.active() }, func() { c.stopAll() }), button("管理配置…", false, nil, c.open), button("会话日志…", false, nil, c.openLogs), button("退出应用", false, nil, c.app.RequestQuit))
	})
}
