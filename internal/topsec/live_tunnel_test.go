package topsec

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"os"
	"strings"
	"testing"
	"time"
	"uneasyconnect/internal/easyconnect"
)

// Opt-in diagnostic: uses a private saved session, or performs one login when
// TOPSEC_TUNNEL_LOGIN_ONCE=1. Never creates interfaces or installs routes.
func TestAuthorizedTunnelHandshake(t *testing.T) {
	p := os.Getenv("TOPSEC_TUNNEL_SESSION")
	cfgPath := os.Getenv("TOPSEC_TUNNEL_CONFIG")
	if (p == "" && os.Getenv("TOPSEC_TUNNEL_LOGIN_ONCE") != "1") || cfgPath == "" {
		t.Skip("explicit private session and config required")
	}
	b, e := os.ReadFile(cfgPath)
	if e != nil {
		t.Fatal(e)
	}
	var cfg struct {
		Server, Username, Password string
		Insecure                   bool
	}
	if json.Unmarshal(b, &cfg) != nil {
		t.Fatal("invalid config")
	}
	c, e := New(easyconnect.Options{Server: cfg.Server, Dialer: &net.Dialer{}, Timeout: 10 * time.Second, Insecure: cfg.Insecure})
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	// Discover before authenticating: do not issue another pre-auth request
	// between receiving the session and opening its data connection.
	probe, e := c.Probe(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	if os.Getenv("TOPSEC_TUNNEL_LOGIN_ONCE") == "1" {
		if e = c.Login(context.Background(), cfg.Username, cfg.Password, nil); e != nil {
			t.Fatal(e)
		}
		b = c.loginInfo
	} else {
		b, e = os.ReadFile(p)
		if e != nil {
			t.Fatal(e)
		}
	}
	session, e := parseLoginResponse(b, nil)
	if e != nil {
		t.Fatal(e)
	}
	var info struct {
		User struct {
			Version string `json:"vpn_version"`
			SM      string `json:"sm_priority"`
		} `json:"user_param"`
		Net struct {
			IP  string `json:"vip_v4"`
			IP6 string `json:"vip_v6"`
		} `json:"net_param"`
	}
	if json.Unmarshal(b, &info) != nil || info.User.Version != "ngvone" || info.User.SM != "SM4" {
		t.Fatal("unverified tunnel policy")
	}
	ip := net.ParseIP(info.Net.IP).To4()
	if ip == nil {
		t.Fatal("missing assigned IPv4")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if probe.DataProtocol != "1" {
		t.Fatal("unverified transport")
	}
	tc, e := TLCPConfig(nil, cfg.Insecure)
	if e != nil {
		t.Fatal(e)
	}
	conn, e := DialTLCP(ctx, c.opts.Dialer, probe.DataEndpoint, c.opts.Timeout, tc)
	if e != nil {
		t.Fatal(e)
	}
	defer conn.Close()
	d, _ := ctx.Deadline()
	conn.SetDeadline(d)
	// First connection has not applied the network configuration yet.
	extended := true
	// Diagnostic override only, to compare the two recovered native layouts.
	if layout := os.Getenv("TOPSEC_TUNNEL_LAYOUT"); layout != "" {
		switch layout {
		case "normal":
			extended = false
		case "extended":
		default:
			t.Fatal("invalid diagnostic layout")
		}
	}
	f, e := tunnelLoginFrame(session, 0, "", extended, true)
	if e != nil {
		t.Fatal(e)
	}
	wire, e := f.MarshalBinary()
	if e != nil {
		t.Fatal(e)
	}
	wire = append([]byte("CONNECT 127.0.0.1:4430 HTTP/1.1\r\nhost:127.0.0.1\r\nUser-Agent: VONE-NA\r\nProxy-Connection: Keep-Alive\r\n\r\n"), wire...)
	if n, e := conn.Write(wire); e != nil || n != len(wire) {
		t.Fatal("tunnel request write failed", e)
	}
	reader := bufio.NewReader(conn)
	prefix, e := reader.Peek(16)
	if e != nil {
		t.Fatal(e)
	}
	if string(prefix[:5]) == "HTTP/" {
		line, e := reader.ReadString('\n')
		if e != nil {
			t.Fatal(e)
		}
		if !strings.Contains(line, " 200 ") {
			t.Fatalf("CONNECT rejected: %.12s", line)
		}
		for total := len(line); ; {
			line, e = reader.ReadString('\n')
			total += len(line)
			if e != nil || total > 16384 {
				t.Fatal("invalid CONNECT headers", e)
			}
			if line == "\r\n" {
				break
			}
		}
		t.Log("CONNECT accepted")
	}
	reply, e := ReadFrame(reader)
	if e != nil {
		t.Fatal(e)
	}
	t.Logf("tunnel reply: return=%d type=%d version=%d payload=%d compressed=%t", reply.Return, reply.Type, reply.Version, len(reply.Payload), reply.Compressed())
	if reply.Type == 8 {
		var rejection struct {
			Session string `json:"session_id"`
		}
		if json.Unmarshal(reply.Payload, &rejection) == nil {
			t.Logf("rejection echoes submitted session: %t", rejection.Session == session)
		}
	}
	if reply.Return != 0 {
		t.Fatal("tunnel rejected session")
	}
	if out := os.Getenv("TOPSEC_TUNNEL_OUTPUT"); out != "" {
		raw, e := reply.MarshalBinary()
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(out, raw, 0600); e != nil {
			t.Fatal(e)
		}
	}
	if e := validateTunnelLoginAck(reply); e != nil {
		t.Fatal(e)
	}

}
