package client

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"

	"golang.org/x/term"

	"uneasyconnect/internal/atrust"
	"uneasyconnect/internal/atrustref/client/atrust/auth"
	"uneasyconnect/internal/easyconnect"
	"uneasyconnect/internal/socks5"
	"uneasyconnect/internal/systemtun"
	"uneasyconnect/internal/topsec"
	"uneasyconnect/internal/vpn"
)

func Run(ctx context.Context, args []string, out io.Writer) error {
	diagnostic := ""
	if len(args) > 0 && args[0] == "debug" {
		if len(args) < 2 {
			return errors.New("usage: uneasyconnect debug {probe|login|apps|routes|check} -config FILE")
		}
		diagnostic = args[1]
		args = args[2:]
		switch diagnostic {
		case "probe", "login", "apps", "routes", "check":
		default:
			return errors.New("unknown debug command; use probe, login, routes or check")
		}
	}
	f := flag.NewFlagSet("uneasyconnect", flag.ContinueOnError)
	f.SetOutput(out)
	f.Usage = func() {
		fmt.Fprintln(out, "Usage: uneasyconnect -config FILE [-config FILE ...]\n       uneasyconnect debug {probe|login|apps|routes|check} -config FILE")
		f.PrintDefaults()
	}
	var summary bool
	if diagnostic == "probe" {
		f.BoolVar(&summary, "summary", false, "show a readable gateway compatibility summary")
	}
	var checkURL string
	var checkInsecure bool
	if diagnostic == "check" {
		f.StringVar(&checkURL, "url", "", "required HTTP(S) target")
		f.BoolVar(&checkInsecure, "insecure", false, "skip target certificate verification (gateway uses configuration)")
	}

	var paths []string
	f.Func("config", "YAML configuration file (repeat for multiple connections)", func(path string) error { paths = append(paths, path); return nil })
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	if len(paths) == 0 {
		return errors.New("-config is required; no default configuration file")
	}
	if len(paths) > 1 {
		if diagnostic != "" {
			return errors.New("debug requires exactly one -config")
		}
		return runMany(ctx, paths, out)
	}
	if diagnostic == "" {
		return Connect(ctx, paths[0], out, nil)
	}
	cfg, err := loadCommandConfig(paths[0], diagnostic, checkURL, checkInsecure)
	if err != nil {
		return err
	}
	cfg.probeSummary = summary
	return connect(ctx, cfg, paths[0], out, nil)
}

var defaultManager Manager

// Connect runs one VPN session and its automatic retries. The observer receives
// true after the tunnel is ready and false while waiting for a new session.
func Connect(ctx context.Context, path string, out io.Writer, observe func(bool)) error {
	return defaultManager.Connect(ctx, path, out, func(ready bool, _ string) {
		if observe != nil {
			observe(ready)
		}
	})
}

func connect(ctx context.Context, cfg Config, path string, out io.Writer, observe func(bool)) error {
	return superviseSessions(ctx, cfg.ATrustMethod == "" && cfg.Reconnect && (cfg.Mode == "connect" || cfg.Mode == "socks" || cfg.Mode == "web"), out,
		func(ctx context.Context, reconnecting bool, ready func()) error {
			if reconnecting && cfg.session != nil {
				cfg.session.beginRetry()
			}
			started := false
			onReady := func() {
				started = true
				ready()
				if observe != nil {
					observe(true)
				}
			}
			for {
				var err error
				if cfg.Outbound == "ssh" {
					err = runSSH(ctx, &cfg, path, out, reconnecting, onReady)
				} else {
					err = runConfigured(ctx, &cfg, path, out, reconnecting, onReady)
				}
				// Never offer to pin an unrelated debug check target or replay an established session.
				if err == nil || started || reconnecting || cfg.Mode == "check" || cfg.probeSummary || ctx.Err() != nil {
					return err
				}
				if err = cfg.confirmGateway(ctx, err); err != nil {
					// Do not replay the initial interactive login if its outcome is unknown.
					if cfg.Protocol != "easyconnect" {
						return &stopReconnectError{err}
					}
					return err
				}
			}
		}, func(ctx context.Context, d time.Duration) error {
			if observe != nil {
				observe(false)
			}
			return waitReconnect(ctx, d)
		}, time.Now)
}

func runConfigured(ctx context.Context, cfg *Config, configPath string, out io.Writer, reconnecting bool, ready func()) error {
	var err error
	server, proxy, mode := &cfg.Server, &cfg.Proxy, &cfg.Mode
	directValue := cfg.Outbound == "direct"
	direct := &directValue
	insecure := cfg.Insecure
	duration, _ := time.ParseDuration(cfg.Timeout)
	timeout := &duration
	if *mode == "connect" && (cfg.session == nil || cfg.session.openTUN == nil) {
		if err := systemtun.CheckSupport(); err != nil {
			return err
		}
	}
	var d easyconnect.Dialer
	if *direct {
		d = cfg.session.dialer(*timeout)
	} else {
		proxyDialer, err := socks5.New(*proxy, *timeout)
		if err != nil {
			return err
		}
		proxyDialer.Underlay = cfg.session.dialer(*timeout)
		d = proxyDialer
	}
	opts := easyconnect.Options{Server: *server, Dialer: d, Timeout: *timeout, Insecure: insecure, Fingerprints: cfg.fingerprints}
	caPEM, err := cfg.loadTLSFiles(&opts)
	if err != nil {
		return err
	}
	opts.ChallengeHandler = cfg.challenge
	if reconnecting {
		opts.NonInteractive = true
		opts.ChallengeHandler = func(context.Context, easyconnect.Challenge) (string, error) {
			return "", errors.New("automatic reconnect requires additional authentication; reconnect manually")
		}
	}
	opts.TOTPSecret = cfg.TOTPSecret
	opts.HID = cfg.EasyConnectHID
	if insecure {
		fmt.Fprintln(os.Stderr, "Gateway TLS certificate verification disabled (connection.tls.verify: false).")
	}
	if cfg.Protocol == "topsec" && *mode == "probe" {
		c, err := topsec.New(opts)
		if err != nil {
			return err
		}
		defer c.Close()
		result, err := c.Probe(ctx)
		if err != nil {
			return err
		}
		return writeProbe(out, cfg, result)
	}
	var c vpnClient
	if cfg.Protocol == "topsec" {
		var tc *topsec.Client
		var id string
		tc, err = topsec.New(opts)
		if err == nil {
			id, err = persistentDeviceID(cfg.TopsecDeviceID, configPath, ".topsec-device-id")
			if err == nil {
				err = tc.SetDeviceID(id)
			}
		}
		if err != nil {
			if tc != nil {
				tc.Close()
			}
			return err
		}
		cfg.TopsecDeviceID = id
		c = &topsecCLI{Client: tc, caPEM: caPEM, cfg: cfg, reconnecting: reconnecting}
	} else if cfg.Protocol == "atrust" {
		if (cfg.session == nil || cfg.session.manager.ChallengeUI == nil) && !term.IsTerminal(int(os.Stdin.Fd())) {
			opts.NonInteractive = true
		}
		var id string
		if *mode != "probe" {
			id, err = persistentDeviceID(cfg.ATrustDeviceID, configPath, ".atrust-device-id")
			if err != nil {
				return fmt.Errorf("读取或保存 aTrust 设备 ID 失败: %w", err)
			}
		}
		cfg.ATrustDeviceID = id
		var ac *atrust.Client
		ac, err = atrust.New(opts, cfg.ATrustDomain, id)
		if err == nil {
			ac.SetLoginMethod(cfg.ATrustMethod)
			if cfg.ATrustMethod == "" && !reconnecting && !opts.NonInteractive {
				ac.PasswordChange = &auth.PasswordChange{Old: cfg.Password, Prompt: func() (string, error) {
					return cfg.requestPassword(ctx, easyconnect.PasswordPolicy{}, cfg.Password)
				}, Saved: cfg.passwordChanged}
			}
		}
		c = ac
	} else {
		c, err = easyconnect.New(opts)
	}
	if err != nil {
		return err
	}
	defer c.Close()
	if *mode == "probe" {
		var result any
		var err error
		switch v := c.(type) {
		case *atrust.Client:
			result, err = v.Probe(ctx)
		case *easyconnect.Client:
			result, err = v.Probe(ctx)
		}
		if err != nil {
			return err
		}
		return writeProbe(out, cfg, result)
	}
	return runClientSession(ctx, cfg, c, out, reconnecting, ready)
}

func runClientSession(ctx context.Context, cfg *Config, c vpnClient, out io.Writer, reconnecting bool, ready func()) error {
	server, proxy, mode := &cfg.Server, &cfg.Proxy, &cfg.Mode
	directValue := cfg.Outbound == "direct"
	direct := &directValue
	user := &cfg.Username
	listen, routes, domains := &cfg.Listen, &cfg.Routes, &cfg.DNSDomains
	exclude, dns, target := &cfg.Exclude, &cfg.DNS, &cfg.Target
	targetInsecure := &cfg.TargetInsecure
	duration, _ := time.ParseDuration(cfg.Timeout)
	timeout := &duration
	password := cfg.Password
	var loginErr error
	if ec, ok := c.(*easyconnect.Client); ok {
		if reconnecting {
			loginErr = ec.Login(ctx, *user, password)
		} else {
			loginErr = loginInteractivePassword(ctx, ec, cfg)
		}
	} else {
		loginErr = c.Login(ctx, *user, password)
	}
	if err := loginErr; err != nil {
		if errors.Is(err, auth.ErrPasswordChange) {
			return &stopReconnectError{err}
		}
		// A lost response to an authentication POST may hide a successful submission.
		var requestErr *url.Error
		if reconnecting && cfg.Protocol == "atrust" && errors.As(err, &requestErr) && strings.EqualFold(requestErr.Op, http.MethodPost) {
			return &stopReconnectError{fmt.Errorf("aTrust 登录结果未确认，请手动连接: %w", err)}
		}
		return err
	}
	if ac, ok := c.(*atrust.Client); ok {
		// Reuse the selected domain only for the lifetime of this connection.
		cfg.ATrustDomain = ac.LoginDomain()
	}
	if *mode == "apps" || *mode == "web" {
		ac, ok := c.(*atrust.Client)
		if !ok {
			return errors.New("网页应用仅适用于 aTrust")
		}
		apps, err := ac.Applications()
		if err != nil {
			return err
		}
		if *mode == "apps" {
			return json.NewEncoder(out).Encode(apps)
		}
		if showWebApps(cfg, apps, out, true) == 0 {
			return errors.New("网关没有可用的 HTTPS 网页应用")
		}
		fmt.Fprintln(out, "网页应用会话已连接，未启动 TUN 或 SOCKS5。浏览器可能需要单独登录。")
		ready()
		ticks, stop := keepaliveTicks(c)
		defer stop()
		for {
			select {
			case <-ctx.Done():
				return nil
			case <-ticks:
				if err := c.KeepAlive(ctx); err != nil {
					return err
				}
			}
		}
	}
	if *mode == "login" {
		fmt.Fprintln(out, "Authentication succeeded. No data tunnel has been established.")
		return nil
	}
	if *mode == "check" && *target == "" {
		return errors.New("-target required in check mode")
	}
	fmt.Fprintln(out, "Authentication succeeded; establishing VPN tunnel...")
	var tunnel *easyconnect.Tunnel
	var err error
	if ec, ok := c.(*easyconnect.Client); ok && ec.HasEnrollmentSession() {
		tunnel, err = ec.OpenEnrolledTunnel(ctx, cfg.Username, cfg.Password)
		if err != nil {
			// The ordinary reconnect loop must not replay enrollment startup.
			return &stopReconnectError{err}
		}
	} else {
		tunnel, err = c.OpenTunnel(ctx)
		if err != nil {
			return err
		}
	}
	defer tunnel.Close()
	if ac, ok := c.(*atrust.Client); ok {
		showWebApps(cfg, ac.WebApplications(), out, false)
	}
	fmt.Fprintln(out, "VPN virtual IP:", tunnel.IP)
	if *mode == "connect" || *mode == "plan" {
		underlay := *proxy
		if *direct {
			underlay = *server
		}
		p, err := tunPlan(ctx, c, *routes, *dns, *domains, *exclude, underlay)
		if err != nil {
			return err
		}
		if *direct {
			if nodes, ok := c.(interface{ UnderlayEndpoints() []string }); ok {
				for _, endpoint := range nodes.UnderlayEndpoints() {
					ips, e := underlayIPs(ctx, endpoint)
					if e != nil {
						return e
					}
					p.Exclude = append(p.Exclude, ips...)
				}
				p, err = systemtun.Normalize(p)
				if err != nil {
					return err
				}
			}
		}
		if *mode == "plan" {
			return json.NewEncoder(out).Encode(p)
		}
		return runTUN(ctx, c, tunnel, p, cfg.Hosts, out, ready, cfg.session)
	}
	// Resource discovery is best-effort here, as before: manual DNS and hosts
	// remain usable when another protocol cannot supply automatic resources.
	resources, _ := networkResources(c, false)
	var dnsIPs []netip.Addr
	if *dns == "auto" {
		dnsIPs = resources.DNS
	} else if *dns != "" {
		for _, value := range strings.Split(*dns, ",") {
			addr, err := netip.ParseAddr(strings.TrimSpace(value))
			if err != nil {
				return errors.New("invalid DNS server IP")
			}
			dnsIPs = append(dnsIPs, addr)
		}
	}
	if tunnel.Policy != nil {
		tunnel.Policy.SetDNS(dnsIPs)
	}
	network, err := vpn.New(tunnel, dnsIPs, resources.Hosts, cfg.Hosts)
	if err != nil {
		return &stopReconnectError{err}
	}
	defer network.Close()
	if *mode == "socks" {
		host, _, err := net.SplitHostPort(*listen)
		if err != nil || !net.ParseIP(host).IsLoopback() {
			return errors.New("-listen must use a loopback IP")
		}
		ln, err := net.Listen("tcp", *listen)
		if err != nil {
			return &stopReconnectError{err}
		}
		defer ln.Close()
		if err := cfg.session.reserveListener(ln.Addr().String()); err != nil {
			return &stopReconnectError{err}
		}
		cfg.Listen = ln.Addr().String()
		runCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		result := make(chan error, 1)
		go func() { result <- socks5.Serve(runCtx, ln, network) }()
		fmt.Fprintln(out, "VPN ready; local SOCKS5:", ln.Addr())
		ready()
		ticks, stopTicks := keepaliveTicks(c)
		defer stopTicks()
		for {
			select {
			case <-ctx.Done():
				cancel()
				<-result
				return nil
			case err := <-network.Errors():
				cancel()
				<-result
				return fmt.Errorf("VPN data channel closed: %w", err)
			case err := <-result:
				return err
			case <-ticks:
				if err := c.KeepAlive(ctx); err != nil {
					cancel()
					<-result
					return fmt.Errorf("VPN keepalive: %w", err)
				}
				fmt.Fprintln(out, "VPN session keepalive succeeded")
			}
		}
	}
	transport := &http.Transport{DialContext: network.DialContext, TLSClientConfig: &tls.Config{InsecureSkipVerify: *targetInsecure}, TLSHandshakeTimeout: *timeout}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: *timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, "GET", *target, nil)
	if err != nil {
		return err
	}
	response, err := client.Do(req)
	if err != nil {
		select {
		case tunnelErr := <-network.Errors():
			return fmt.Errorf("VPN data channel: %w", tunnelErr)
		default:
			return err
		}
	}
	defer response.Body.Close()
	b, err := io.ReadAll(io.LimitReader(response.Body, 4096))
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "VPN target HTTP status: %d; content-type: %s; sampled bytes: %d\n", response.StatusCode, response.Header.Get("Content-Type"), len(b))
	return nil
}

type vpnClient interface {
	Close()
	Login(context.Context, string, string) error
	OpenTunnel(context.Context) (*easyconnect.Tunnel, error)
	Resources() (easyconnect.Resources, error)
	KeepAlive(context.Context) error
}

func showWebApps(cfg *Config, entries []atrust.Application, out io.Writer, list bool) int {
	var apps []WebApplication
	for _, a := range entries {
		if a.Address != "" {
			apps = append(apps, WebApplication{a.Name, a.Address})
		}
	}
	if cfg.session != nil && cfg.session.manager.OnWebApps != nil {
		cfg.session.manager.OnWebApps(cfg.profilePath, apps)
	} else if list {
		for _, app := range apps {
			fmt.Fprintf(out, "%s  %s\n", app.Name, app.Address)
		}
	} else if len(apps) > 0 {
		fmt.Fprintf(out, "网关下发了 %d 个 HTTPS 应用，可通过 debug apps 查看。\n", len(apps))
	}
	return len(apps)
}
