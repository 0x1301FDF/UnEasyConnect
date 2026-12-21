package main

import (
	"context"
	_ "embed"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/nsgo-dev/nsgo"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/desktop"
	"uneasyconnect/desktop/internal/elevate"
	"uneasyconnect/internal/client"
)

//go:embed assets/Icon.png
var appIcon []byte

//go:embed assets/TrayIdle.png
var trayIdle []byte

//go:embed assets/TrayBusy.png
var trayBusy []byte

//go:embed assets/TrayConnected.png
var trayConnected []byte

func main() {
	if elevate.RunHelper(os.Args[1:]) {
		return
	}
	nsgo.Run(App, nsgo.HideDock(), nsgo.InstanceKey("io.github.nemoalex.uneasyconnect"))
}

type controller struct {
	openWindows                     int
	errorWindows                    map[string]*core.Window
	seconds                         string
	proxy                           proxyForm
	app                             *core.Scope
	file                            client.ProfileFile
	path, dir, hosts, pendingDelete string
	paths                           []string
	dialog                          *core.Signal[string]
	dirty                           bool
	refresh                         *core.Signal[int]
	status, notice, logs, tab       *core.Signal[string]
	manager                         client.Manager
	sessions                        map[string]*connection
	history                         map[string]string
	changes                         *core.Signal[int]
	quitting                        bool
}

func App(app *core.Scope) {
	dir, err := os.UserConfigDir()
	if err != nil {
		panic(err)
	}
	start(app, filepath.Join(dir, "UnEasyConnect", "profiles"))
}

func start(app *core.Scope, dir string) *controller {
	desktop.SetShutdownMode(app, desktop.ShutdownOnExplicit)
	c := &controller{
		app:          app,
		errorWindows: make(map[string]*core.Window),
		sessions:     make(map[string]*connection),
		history:      make(map[string]string),
		changes:      core.NewSignal(app, 0),
		refresh:      core.NewSignal(app, 0),
		status:       core.NewSignal(app, "未连接"),
		notice:       core.NewSignal(app, ""),
		logs:         core.NewSignal(app, ""),
		tab:          core.NewSignal(app, "VPN 网关"),
		dialog:       core.NewSignal(app, ""),
	}
	var pool elevate.Pool
	c.manager.AcquireTUN = pool.Acquire
	c.manager.PasswordUI = c
	c.manager.ChallengeUI = c
	c.initProfiles(dir)
	desktop.OnReopen(app, c.open)
	desktop.OnQuitRequest(app, func(q *desktop.QuitRequest) {
		if c.pendingDelete != "" && !q.Forced() {
			q.Cancel()
			return
		}
		if !c.active() {
			return
		}
		c.quitting = true
		done := c.stopAll()
		allow := q.Defer()
		go func() {
			for _, d := range done {
				<-d
			}
			allow(true)
		}()
	})
	app.OnQuit(func(ctx context.Context) {
		for _, d := range c.stopAll() {
			select {
			case <-d:
			case <-ctx.Done():
				return
			}
		}
	})
	trayOptions := desktop.TrayOptions{
		Tooltip: "UnEasyConnect", Width: 24,
		View: func(cx *core.Scope) core.Node {
			return core.Dynamic(func(cx *core.Scope) core.Node {
				icon := box("relative size-5", core.Image{
					Source: core.ImageSource{Data: appIcon}, Class: "size-5",
				})
				if c.active() {
					color := "bg-amber-400"
					if strings.HasPrefix(c.status.Get(), "已连接") {
						color = "bg-emerald-500"
					}
					icon.Children = append(icon.Children, box("absolute right-0 bottom-0 size-2 rounded-full border border-white "+color))
				}
				return box("flex-1 items-center justify-center", icon)
			})
		},
		Menu: func() []desktop.MenuItem {
			items := []desktop.MenuItem{{Label: "UnEasyConnect · " + c.status.Get(), Disabled: true}}
			for _, p := range c.paths {
				if s := c.sessions[p]; s != nil {
					items = append(items, desktop.MenuItem{Label: "断开 " + c.name(p) + " · " + s.state, Disabled: s.state == "正在断开", OnSelect: func() { c.stop(p) }})
				} else {
					items = append(items, desktop.MenuItem{Label: c.name(p), Disabled: p == c.path && c.dirty, OnSelect: func() { c.connect(p) }})
				}
			}
			if c.active() {
				items = append(items, desktop.MenuItem{Label: "全部断开", OnSelect: func() { c.stopAll() }})
			}
			return append(items, []desktop.MenuItem{
				{Label: "管理配置…", OnSelect: c.open},
				{Label: "会话日志…", OnSelect: c.openLogs},
				{Separator: true},
				{Label: "退出 UnEasyConnect", OnSelect: app.RequestQuit},
			}...)
		},
	}
	if runtime.GOOS == "darwin" {
		// A custom view bypasses the system's template-image tinting.
		trayOptions.View = nil
		trayOptions.Icon = trayIdle
		trayOptions.Template = true
	}
	tray := desktop.NewTray(app, trayOptions)
	if runtime.GOOS == "darwin" {
		app.Effect(func() {
			icon := trayIdle
			if strings.HasPrefix(c.status.Get(), "已连接") {
				icon = trayConnected
			} else if c.active() {
				icon = trayBusy
			}
			tray.SetIcon(icon, true)
		})
	}
	if runtime.GOOS == "linux" {
		// Some desktops have no StatusNotifier host. Keep the settings window reachable.
		app.Effect(func() {
			if tray.Visible() {
				desktop.SetShutdownMode(app, desktop.ShutdownOnExplicit)
			} else {
				desktop.SetShutdownMode(app, desktop.ShutdownOnLastWindowClose)
				app.Untrack(c.openSession)
			}
		})
	}
	if c.file.Path == "" || !tray.Visible() {
		c.open()
	}
	return c
}

func (c *controller) openWindow(opts desktop.WindowOptions, content func(*core.Scope) core.Node) *core.Window {
	return desktop.OpenWindow(c.app, opts, func(cx *core.Scope) core.Node {
		if cx.Env().OS() == core.OSMacOS {
			cx.OnKeyWith("mod+w", core.KeyOptions{When: core.KeyAlways}, cx.CloseWindow)
			// Keyed windows mount once, even when the tray raises them again.
			c.openWindows++
			if c.openWindows == 1 {
				desktop.SetDockVisible(c.app, true)
			}
			cx.Cleanup(func() {
				c.openWindows--
				if c.openWindows == 0 {
					desktop.SetDockVisible(c.app, false)
				}
			})
		}
		return content(cx)
	})
}

func (c *controller) open() {
	c.openWindow(desktop.WindowOptions{Key: "settings", Title: "UnEasyConnect", Width: 1020, Height: 680, Constraints: desktop.WindowConstraints{MinWidth: 940, MinHeight: 550}}, c.window)
}

func (c *controller) redraw() { c.refresh.Set(c.refresh.GetUntracked() + 1) }

func (c *controller) locked() bool { c.changes.Get(); return c.sessions[c.path] != nil }

func (c *controller) save() bool {
	if c.locked() || c.path == "" {
		return false
	}
	if c.dirty || c.file.Path != c.path {
		if ec := c.file.VPN.EasyConnect; ec != nil && ec.HID != nil && strings.TrimSpace(ec.HID.ID) == "" {
			c.tab.Set("VPN 网关")
			c.notice.Set("请填写硬件特征码或关闭手动指定")
			return false
		}
		if err := c.applyHosts(); err != nil {
			c.notice.Set(err.Error())
			return false
		}
		seconds := strings.TrimSpace(c.seconds)
		if seconds != timeoutSeconds(c.file.Connection.Timeout) {
			if seconds == "" {
				c.file.Connection.Timeout = ""
			} else {
				d, err := time.ParseDuration(seconds + "s")
				if err != nil || d <= 0 || strings.Trim(seconds, "0123456789.") != "" {
					c.tab.Set("出站方式")
					c.notice.Set("连接超时请填写大于 0 的秒数")
					return false
				}
				c.file.Connection.Timeout = seconds + "s"
			}
		}
		raw, err := c.proxy.encode()
		if err != nil {
			c.tab.Set("出站方式")
			c.notice.Set(err.Error())
			return false
		}
		c.file.Connection.Transport = ""
		if c.proxy.mode == "ssh" {
			c.file.Connection.Transport = "ssh"
		} else {
			c.file.Connection.SSH = client.SSHOptions{}
		}
		c.file.Connection.ProxyURL = raw
		c.file.Connection.UseProxy = raw != ""
		if c.file.Network.Routes.Mode != "manual" {
			c.file.Network.Routes.Include = nil
		}
		if c.file.Network.DNS.Mode != "manual" {
			c.file.Network.DNS.Servers = nil
		}
		if c.file.Network.DNS.Mode == "disabled" {
			c.file.Network.DNS.Domains = nil
		}
		if err := c.file.Save(c.path); err != nil {
			c.notice.Set(err.Error())
			return false
		}
		c.dirty = false
		c.app.Storage().SetItem("profilePath", c.path)
	}
	c.notice.Set("配置已保存")
	return true
}
