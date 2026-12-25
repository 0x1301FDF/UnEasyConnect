package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	diag "uneasyconnect/internal/diagnostic"
	"uneasyconnect/internal/systemtun"
)

// TunnelInfo describes a running TUN. The slices are read-only snapshots.
type TunnelInfo struct {
	Interface string
	IP        netip.Addr
	DNS       []netip.Addr
	Routes    []netip.Prefix
}

type WebApplication struct{ Name, Address string }

// Manager owns reservations for the full lifetime of each Connect call,
// including intervals between attempts. Its zero value is ready to use.
type Manager struct {
	ConfirmSource ConfirmSource
	OnWebApps     func(string, []WebApplication)
	// PasswordUI handles interactive changes for desktop sessions. Set before use.
	PasswordUI    PasswordUI
	ChallengeUI   ChallengeUI
	CertificateUI CertificateUI
	// AcquireTUN lets desktop sessions request temporary network privileges.
	AcquireTUN func(context.Context) (systemtun.Backend, func(), error)
	// OnProfile reports the gateway configured for this connection.
	OnProfile func(path, protocol, server string)
	// OnTunnel receives the initial network and subsequent successful route additions.
	// It must enqueue the update without blocking or calling back into Manager.
	OnTunnel func(path string, info TunnelInfo)
	// OnDeviceTrust may query the active session. It must enqueue updates.
	OnDeviceTrust func(path string, trusted bool)
	mu            sync.Mutex
	sessions      map[string]*session
}

type session struct {
	manager   *Manager
	openTUN   systemtun.Backend
	file      os.FileInfo
	label     string
	endpoints map[netip.Addr]bool
	plan      systemtun.Plan
	ip        netip.Addr
	listen    string
	trust     func(context.Context, string) (bool, error)
	retrying  bool
}
type sessionKey struct{}

func (m *Manager) acquire(path string) (*session, error) {
	file, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, s := range m.sessions {
		if os.SameFile(file, s.file) || path == s.label {
			return nil, fmt.Errorf("configuration already running: %s", path)
		}
	}
	if m.sessions == nil {
		m.sessions = make(map[string]*session)
	}
	s := &session{manager: m, file: file, label: path, endpoints: make(map[netip.Addr]bool)}
	m.sessions[path] = s
	return s, nil
}
func (s *session) release() {
	s.manager.mu.Lock()
	defer s.manager.mu.Unlock()
	if s.manager.sessions[s.label] == s {
		delete(s.manager.sessions, s.label)
	}
}

// Connect runs until the caller cancels ctx or the session terminates.
// observe receives the bound SOCKS address when ready, or an empty address for TUN.
func (m *Manager) Connect(ctx context.Context, path string, out io.Writer, observe func(ready bool, listen string)) (result error) {
	defer func() { diag.Printf(ctx, "session.end result=%s", diag.Result(result)) }()
	s, err := m.acquire(path)
	if err != nil {
		ctx = diag.Start(ctx, "")
		return err
	}
	defer s.release()
	cfg, err := loadRuntime(ctx, path, "", "", false, m.ConfirmSource)
	if ctx.Err() != nil && errors.Is(err, context.Canceled) {
		return nil
	}
	ctx = diag.Start(ctx, cfg.Protocol)
	diag.Printf(ctx, "config.load result=%s", diag.Result(err))
	if err != nil {
		return err
	}
	if m.OnProfile != nil {
		m.OnProfile(path, cfg.Protocol, cfg.Server)
	}
	cfg.session = s
	cfg.passwordUI = m.PasswordUI
	if cfg.Mode == "connect" && m.AcquireTUN != nil {
		open, release, err := m.AcquireTUN(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		defer release()
		s.openTUN = open
	}
	if cfg.Mode == "socks" {
		addr, err := netip.ParseAddrPort(cfg.Listen)
		if err != nil {
			return err
		}
		if addr.Port() != 0 {
			if err := s.reserveListener(addr.String()); err != nil {
				return err
			}
		}
	}
	return connect(context.WithValue(ctx, sessionKey{}, s), cfg, path, out, func(ready bool) {
		if observe != nil {
			observe(ready, s.listen)
		}
	})
}

// The old interface has been removed before a retry. Its routes remain
// reserved against peers, but must not block this session's new gateway.
func (s *session) beginRetry() {
	s.manager.mu.Lock()
	defer s.manager.mu.Unlock()
	s.retrying = true
	clear(s.endpoints)
	s.trust = nil
}

func (s *session) protect(ip netip.Addr) error {
	ip = ip.Unmap()
	if s == nil || !ip.Is4() {
		return nil
	}
	s.manager.mu.Lock()
	defer s.manager.mu.Unlock()
	for _, other := range s.manager.sessions {
		if other == s && s.retrying {
			continue
		}
		if other.ip == ip || contains(other.plan.Routes, ip) {
			return &stopReconnectError{fmt.Errorf("outbound address %s conflicts with VPN %s", ip, other.label)}
		}
	}
	s.endpoints[ip] = true
	return nil
}

// DNS may have rotated since the connection was opened. Keep actual socket
// endpoints outside broad routes as well as the currently advertised nodes.
func (s *session) excludeEndpoints(p systemtun.Plan) (systemtun.Plan, error) {
	if s != nil {
		s.manager.mu.Lock()
		for ip := range s.endpoints {
			if p.Contains(ip) {
				p.Exclude = append(p.Exclude, ip)
			}
		}
		s.manager.mu.Unlock()
	}
	return systemtun.Normalize(p)
}

func contains(routes []netip.Prefix, ip netip.Addr) bool {
	for _, r := range routes {
		if r.Contains(ip) {
			return true
		}
	}
	return false
}

// reserve replaces the previous attempt's plan only after checking all peers.
// A failed setup is released by Connect after the caller's cleanup completes.
func (s *session) reserve(ip netip.Addr, p systemtun.Plan) error {
	if s == nil {
		return nil
	}
	s.manager.mu.Lock()
	defer s.manager.mu.Unlock()
	for _, peer := range s.manager.sessions {
		for addr := range peer.endpoints {
			if addr == ip || contains(p.Routes, addr) {
				return fmt.Errorf("outbound address %s reserved by %s", addr, peer.label)
			}
		}
		if peer == s {
			continue
		}
		if err := systemtun.Conflict(ip, p, peer.ip, peer.plan); err != nil {
			return fmt.Errorf("conflict with %s: %w", peer.label, err)
		}
	}
	// systemtun.Open re-normalizes its copy. Keep our shared slices independent.
	p.Routes = slices.Clone(p.Routes)
	p.Domains = slices.Clone(p.Domains)
	s.ip, s.plan = ip, p
	s.retrying = false
	return nil
}

// TrustDevice runs an explicit, user-confirmed action on the active session.
// It rejects a callback left behind by a connection that has ended or retried.
func (m *Manager) TrustDevice(ctx context.Context, path string) error {
	m.mu.Lock()
	s := m.sessions[path]
	var trust func(context.Context, string) (bool, error)
	var notify func(string, bool)
	if s != nil {
		trust, notify = s.trust, m.OnDeviceTrust
	}
	m.mu.Unlock()
	if trust == nil {
		return errors.New("当前连接不支持信任设备，或正在重连")
	}
	trusted, err := trust(ctx, path)
	if err != nil {
		return err
	}
	m.mu.Lock()
	active := m.sessions[path] == s
	m.mu.Unlock()
	if active && notify != nil {
		notify(path, trusted)
	}
	return nil
}

// Called with manager.mu held. A reserved plan is only ever appended to
// or replaced, so previous snapshots remain valid across retries.
func (s *session) reportTunnel(name string) {
	if notify := s.manager.OnTunnel; notify != nil {
		notify(s.label, TunnelInfo{Interface: name, IP: s.ip, DNS: slices.Clone(s.plan.DNS), Routes: slices.Clip(s.plan.Routes)})
	}
}

func (s *session) addRoute(name string, ip netip.Addr, add func(string, netip.Addr) error) error {
	if s == nil {
		return add(name, ip)
	}
	s.manager.mu.Lock()
	defer s.manager.mu.Unlock()
	if s.manager.sessions[s.label] != s {
		return errors.New("session closed")
	}
	if contains(s.plan.Routes, ip) {
		return nil
	}
	for _, peer := range s.manager.sessions {
		if peer.endpoints[ip] || peer.ip == ip || contains(peer.plan.Routes, ip) {
			return fmt.Errorf("dynamic route %s conflicts with %s", ip, peer.label)
		}
	}
	if err := add(name, ip); err != nil {
		return err
	}
	s.plan.Routes = append(s.plan.Routes, netip.PrefixFrom(ip, 32))
	s.reportTunnel(name)
	return nil
}

func (s *session) reserveListener(address string) error {
	if s == nil {
		return nil
	}
	s.manager.mu.Lock()
	defer s.manager.mu.Unlock()
	for _, peer := range s.manager.sessions {
		if peer != s && peer.listen == address {
			return fmt.Errorf("SOCKS address %s reserved by %s", address, peer.label)
		}
	}
	s.listen = address
	return nil
}

type taggedWriter struct {
	mu  *sync.Mutex
	out io.Writer
	tag string
}

func (w taggedWriter) Write(b []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	prefix := "[" + w.tag + "] "
	_, err := fmt.Fprintln(w.out, prefix+strings.ReplaceAll(strings.TrimSuffix(string(b), "\n"), "\n", "\n"+prefix))
	if err != nil {
		return 0, err
	}
	return len(b), nil
}

func runMany(ctx context.Context, paths []string, out io.Writer) error {
	var m Manager
	var mu sync.Mutex
	results := make(chan error, len(paths))
	for _, path := range paths {
		go func() {
			w := taggedWriter{&mu, out, filepath.Base(path)}
			err := m.Connect(ctx, path, w, nil)
			if err != nil {
				fmt.Fprintln(w, err)
				err = fmt.Errorf("%s: %w", path, err)
			}
			results <- err
		}()
	}
	var failures []error
	for range paths {
		if err := <-results; err != nil {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}

// ControlContext receives the resolved IP, including redirects and secondary
// nodes, before the OS connects the socket.
func (s *session) dialer(timeout time.Duration) *net.Dialer {
	d := &net.Dialer{Timeout: timeout}
	if s != nil {
		d.ControlContext = func(_ context.Context, _, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil {
				return err
			}
			return s.protect(ap.Addr())
		}
	}
	return d
}
