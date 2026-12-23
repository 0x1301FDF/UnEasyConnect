package atrust

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"

	"uneasyconnect/internal/atrustref/client"
)

func tlsConfig(config *tls.Config, keyLogWriter io.Writer) *tls.Config {
	if config == nil {
		config = &tls.Config{}
	} else {
		config = config.Clone()
	}
	if keyLogWriter != nil {
		config.KeyLogWriter = keyLogWriter
	}
	return config
}

// tunnelTLSConfig mirrors the official client's standard TLS transport.
func tunnelTLSConfig(keyLogWriter io.Writer) *tls.Config {
	return tlsConfig(&tls.Config{
		InsecureSkipVerify:     true,
		SessionTicketsDisabled: true,
	}, keyLogWriter)
}

// NodeTLSError identifies the handshake which supplied the untrusted leaf.
type NodeTLSError struct {
	Address string
	Err     error
}

func (e *NodeTLSError) Error() string { return "aTrust node " + e.Address + ": " + e.Err.Error() }
func (e *NodeTLSError) Unwrap() error { return e.Err }

func nodeTLSConfig(dialer client.UnderlayDialer, address string, fallback *tls.Config) *tls.Config {
	if provider, ok := dialer.(interface{ TunnelTLSConfig(string) *tls.Config }); ok {
		return provider.TunnelTLSConfig(address).Clone()
	}
	if provider, ok := dialer.(interface{ TLSConfig() *tls.Config }); ok {
		return provider.TLSConfig().Clone()
	}
	return tlsConfig(fallback, nil)
}

func dialTLSContext(ctx context.Context, dialer client.UnderlayDialer, network, address string, config *tls.Config) (*tls.Conn, error) {
	if dialer == nil {
		return nil, errors.New("underlay dialer is required")
	}
	rawConn, err := dialer.DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	config = nodeTLSConfig(dialer, address, config)
	if config.ServerName == "" {
		host, _, splitErr := net.SplitHostPort(address)
		if splitErr == nil {
			config.ServerName = host
		}
	}
	tlsConn := tls.Client(rawConn, config)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = rawConn.Close()
		return nil, &NodeTLSError{Address: address, Err: err}
	}
	return tlsConn, nil
}
