package client

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"gitee.com/Trisia/gotlcp/tlcp"
	utls "github.com/refraction-networking/utls"
	"golang.org/x/term"
	ref "uneasyconnect/internal/atrustref/client/atrust"
	"uneasyconnect/internal/easyconnect"
)

type CertificateUI interface {
	ConfirmCertificate(context.Context, string, string) bool
	CertificateSaved(string, ProfileFile)
}

// Only use the leaves presented on the failed handshake, never a CA from
// the chain or a certificate fetched on a second connection.
func gatewayCertificates(err error) ([]easyconnect.GatewayCertificate, bool) {
	var pin *easyconnect.FingerprintMismatch
	var standard *tls.CertificateVerificationError
	var tunnel *utls.CertificateVerificationError
	var national *tlcp.CertificateVerificationError
	var chain []*x509.Certificate
	switch {
	case errors.As(err, &pin):
		return pin.Certificates, len(pin.Certificates) > 0
	case errors.As(err, &standard):
		chain = standard.UnverifiedCertificates
	case errors.As(err, &tunnel):
		chain = tunnel.UnverifiedCertificates
	case errors.As(err, &national):
		if len(national.UnverifiedCertificates) < 2 {
			return nil, false
		}
		var pair []easyconnect.GatewayCertificate
		for i, role := range []string{"签名证书", "加密证书"} {
			c := national.UnverifiedCertificates[i]
			pair = append(pair, easyconnect.NewGatewayCertificate(role, c.Raw, c.NotBefore, c.NotAfter))
		}
		return pair, true
	}
	if len(chain) == 0 {
		return nil, false
	}
	c := chain[0]
	return []easyconnect.GatewayCertificate{easyconnect.NewGatewayCertificate("服务器证书", c.Raw, c.NotBefore, c.NotAfter)}, true
}

func (cfg *Config) confirmGateway(ctx context.Context, failure error) error {
	var cleanup *cleanupError
	var stop *stopReconnectError
	if errors.As(failure, &cleanup) || errors.As(failure, &stop) || cfg.Insecure {
		return failure
	}
	certs, ok := gatewayCertificates(failure)
	if !ok {
		return failure
	}
	var ui CertificateUI
	if cfg.session != nil {
		ui = cfg.session.manager.CertificateUI
	}
	fd := int(os.Stdin.Fd())
	if ui == nil && !term.IsTerminal(fd) {
		return failure
	}
	var msg strings.Builder
	fmt.Fprintf(&msg, "配置网关  %s\n", cfg.Server)
	var node *ref.NodeTLSError
	address := ""
	if errors.As(failure, &node) {
		if cfg.Protocol != "atrust" || node.Address == "" {
			return failure
		}
		address = node.Address
		fmt.Fprintf(&msg, "aTrust 隧道节点  %s\n", address)
		if len(cfg.tunnelPins[address]) > 0 {
			msg.WriteString("节点证书与已保存的指纹不符，可能是证书更换或节点被冒充。原指纹将保留。\n")
		} else {
			msg.WriteString("无法验证此隧道节点的证书。门户和隧道可能使用不同的证书。\n")
		}
		msg.WriteString("确认后，仅此节点按指纹验证，跳过 CA、域名和有效期检查。登录门户和其他节点的验证设置不变。\n")
	} else if len(cfg.fingerprints) > 0 {
		msg.WriteString("证书与白名单不匹配，可能是证书更换或网关被冒充。原指纹将保留。\n")
	} else {
		var unknown x509.UnknownAuthorityError
		var invalid x509.CertificateInvalidError
		var hostname x509.HostnameError
		switch {
		case errors.As(failure, &unknown):
			msg.WriteString("证书签发机构不受信任。")
		case errors.As(failure, &hostname):
			msg.WriteString("证书与网关地址不匹配。")
		case errors.As(failure, &invalid) && invalid.Reason == x509.Expired:
			msg.WriteString("证书已过期或尚未生效。")
		default:
			msg.WriteString("无法验证网关证书。")
		}
		msg.WriteString("加入后，本配置将只信任白名单内的证书，不再检查 CA、域名和有效期。\n")
	}
	var added []string
	for _, cert := range certs {
		if address != "" {
			cert.Role = "隧道服务器证书"
		}
		fmt.Fprintf(&msg, "\n%s  %s 至 %s\nSHA-256\n%s\n", cert.Role, cert.NotBefore.Format(time.DateOnly), cert.NotAfter.Format(time.DateOnly), cert.SHA256)
		added = append(added, cert.SHA256)
	}
	msg.WriteString("\n请先通过可信渠道核对指纹。无法确认时请取消连接。")
	if ui != nil {
		if !ui.ConfirmCertificate(ctx, cfg.profilePath, msg.String()) {
			return failure
		}
	} else {
		accepted, err := terminalConfirmCertificate(ctx, fd, msg.String())
		if err != nil {
			return err
		}
		if !accepted {
			return failure
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	file, err := cfg.saveFingerprints(address, added)
	if err != nil {
		return &stopReconnectError{fmt.Errorf("无法保存网关证书白名单：%w", err)}
	}
	if ui != nil {
		ui.CertificateSaved(cfg.profilePath, file)
	}
	return nil
}

func terminalConfirmCertificate(ctx context.Context, fd int, message string) (bool, error) {
	return terminalConfirm(ctx, fd, message, "加入当前配置的白名单并重试？")
}

func terminalConfirm(ctx context.Context, fd int, message, question string) (bool, error) {
	prompt, err := beginPrompt(ctx)
	if err != nil {
		return false, err
	}
	defer prompt.close()
	state, err := term.GetState(fd)
	if err != nil {
		return false, err
	}
	defer term.Restore(fd, state)
	fmt.Fprint(os.Stderr, message, "\n", question, "[y/N] ")
	answer, err := prompt.read(ctx, fd)
	return strings.EqualFold(answer, "y") || strings.EqualFold(answer, "yes"), err
}

func (cfg *Config) saveFingerprints(address string, added []string) (ProfileFile, error) {
	keys := []string{"connection", "tls", "fingerprint"}
	count := func(c *Config) int { return len(c.fingerprints) }
	if address != "" {
		keys = []string{"vpn", "atrust", "tunnel_fingerprints", address}
		count = func(c *Config) int { return len(c.tunnelPins[address]) }
	}
	return cfg.updateProfileField(keys, func(old string) string {
		if old != "" {
			added = append([]string{old}, added...)
		}
		return strings.Join(added, ", ")
	}, func(next Config) error {
		if count(&next) <= count(cfg) {
			return errors.New("没有新的证书指纹")
		}
		return nil
	})
}
