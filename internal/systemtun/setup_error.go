package systemtun

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"strings"
)

// SetupError carries the failing operation across the desktop helper boundary.
type SetupError struct {
	Stage         string
	Reason        string
	Prefix        netip.Prefix `json:",omitzero"`
	Guarded       bool         `json:",omitempty"`
	Source        string       `json:",omitempty"`
	Interface     string       `json:",omitempty"`
	VPNInterface  string       `json:",omitempty"`
	MatchedPrefix netip.Prefix `json:",omitzero"`
	Err           error        `json:"-"`
}

func (e *SetupError) Error() string        { return e.Err.Error() }
func (e *SetupError) Unwrap() error        { return e.Err }
func (e *SetupError) Is(target error) bool { return e.Guarded && target == ErrGuardedRoute }

func diagnosticInterface(name string) string {
	if len(name) <= 64 && systemInterface.MatchString(name) {
		return name
	}
	return ""
}

func knownReason(s string) bool {
	switch s {
	case "already_exists", "access_denied", "timeout", "other", "lookup_failed", "unreadable",
		"interface_mismatch", "limit", "dns_conflict", "self", "excluded", "missing", "session_conflict",
		"unavailable", "owned", "other_tunnel", "verified":
		return true
	}
	return false
}

// SetupDiagnostic accepts only known labels, including on replies from the helper.
func SetupDiagnostic(err error) string {
	var e *SetupError
	if !errors.As(err, &e) {
		return ""
	}
	switch e.Stage {
	case "wintun", "adapter", "address", "route", "dns", "route_add", "route_lookup", "route_verify":
	default:
		return ""
	}
	if !knownReason(e.Reason) {
		return ""
	}
	s := " stage=" + e.Stage + " reason=" + e.Reason
	if e.Prefix.IsValid() && e.Prefix.Addr().Is4() {
		s += " prefix=" + e.Prefix.String()
	}
	switch e.Source {
	case "tunnel", "session", "system":
		s += " source=" + e.Source
	}
	if name := diagnosticInterface(e.Interface); name != "" {
		s += " interface=" + name
	}
	if name := diagnosticInterface(e.VPNInterface); name != "" {
		s += " vpn_interface=" + name
	}
	if e.MatchedPrefix.IsValid() && e.MatchedPrefix.Addr().Is4() {
		s += " matched_prefix=" + e.MatchedPrefix.String()
	}
	return s
}

// RouteEvent is also the wire format for privileged helper diagnostics.
// Never pass through arbitrary command output or user-named adapters.
type RouteEvent struct {
	Prefix            netip.Prefix
	Action, Reason    string
	Interface, Source string
	Guarded, DNS      bool
}

var systemInterface = regexp.MustCompile(`^(?:(?:utun|tun|wg|uec|ppp|tap|en|eth|lo|bridge|if|ipsec|awdl|veth|wlan|wl|vpn)[0-9]+|lo|UnEasyConnect-[0-9]+-[0-9]+)$`)

func (e RouteEvent) Diagnostic() string {
	if !e.Prefix.IsValid() || !e.Prefix.Addr().Is4() || !knownReason(e.Reason) {
		return ""
	}
	switch e.Action {
	case "split", "reuse", "skip", "verify", "failed", "pin":
	default:
		return ""
	}
	s := fmt.Sprintf(" action=%s prefix=%s reason=%s guarded=%t dns=%t", e.Action, e.Prefix, e.Reason, e.Guarded, e.DNS)
	switch e.Source {
	case "":
	case "session", "system", "tunnel":
		s += " source=" + e.Source
	default:
		return ""
	}
	if e.Interface != "" {
		if !systemInterface.MatchString(e.Interface) {
			return ""
		}
		s += " interface=" + e.Interface
	}
	return s
}

func (p Plan) report(e RouteEvent) {
	if p.Report != nil {
		p.Report(e)
	}
}

func windowsSetupError(stage, operation string, err error) error {
	if err == nil {
		return nil
	}
	reason, hint := "other", ""
	text := strings.ToLower(err.Error())
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		reason, hint = "timeout", "，操作超时，请稍后重试"
	case errors.Is(err, os.ErrPermission), strings.Contains(text, "access is denied"), strings.Contains(text, "requires elevation"), strings.Contains(text, "拒绝访问"), strings.Contains(text, "需要提升"):
		reason, hint = "access_denied", "，请确认已授予管理员权限"
	case errors.Is(err, os.ErrExist), strings.Contains(text, "already exists"), strings.Contains(text, "已存在"), strings.Contains(text, "已經存在"):
		reason = "already_exists"
		switch stage {
		case "address":
			hint = "，该地址可能已被其他网卡占用。请检查其他 VPN 是否仍在运行，断开冲突连接后重试"
		case "route":
			hint = "，请检查是否已有相同路由，或其他 VPN 是否仍在运行"
		case "adapter":
			hint = "，请检查是否存在同名虚拟网卡"
		}
	}
	return &SetupError{Stage: stage, Reason: reason, Err: fmt.Errorf("%s失败%s（%w）", operation, hint, err)}
}
