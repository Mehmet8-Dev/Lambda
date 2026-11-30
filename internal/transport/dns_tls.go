package transport

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"time"
)

type DNSConfig struct {
	ResolverAddr string
	Timeout      time.Duration
	StaticMap    map[string]string
}

// NewDialContext applies static host mappings first, then the configured DNS
// resolver. It is suitable for grpc.WithContextDialer.
func NewDialContext(cfg DNSConfig) func(context.Context, string) (net.Conn, error) {
	resolver := NewCustomResolver(cfg)
	dialer := &net.Dialer{Timeout: cfg.Timeout, Resolver: resolver}
	return func(ctx context.Context, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		if ip := cfg.StaticMap[host]; ip != "" {
			address = net.JoinHostPort(ip, port)
		}
		return dialer.DialContext(ctx, "tcp", address)
	}
}

// ParseStaticMap parses comma-separated host=address entries used by CLI flags.
func ParseStaticMap(raw string) (map[string]string, error) {
	out := make(map[string]string)
	if strings.TrimSpace(raw) == "" {
		return out, nil
	}
	for _, entry := range strings.Split(raw, ",") {
		parts := strings.SplitN(strings.TrimSpace(entry), "=", 2)
		if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" || net.ParseIP(strings.TrimSpace(parts[1])) == nil {
			return nil, fmt.Errorf("invalid static DNS mapping %q (expected host=IP)", entry)
		}
		out[strings.TrimSpace(parts[0])] = strings.TrimSpace(parts[1])
	}
	return out, nil
}

func NewCustomResolver(cfg DNSConfig) *net.Resolver {
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 3 * time.Second
	}

	dialer := &net.Dialer{Timeout: timeout}

	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			target := address
			if cfg.ResolverAddr != "" {
				target = cfg.ResolverAddr
			}
			return dialer.DialContext(ctx, "udp", target)
		},
	}
}

func (c DNSConfig) LookupHost(ctx context.Context, host string) ([]string, error) {
	if ip, ok := c.StaticMap[host]; ok && ip != "" {
		return []string{ip}, nil
	}
	return NewCustomResolver(c).LookupHost(ctx, host)
}

type MTLSConfig struct {
	CertFile   string
	KeyFile    string
	CAFile     string
	ServerName string
}

func (m MTLSConfig) BuildClientTLS() (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(m.CertFile, m.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("load client cert/key: %w", err)
	}

	caPool, err := loadCAPool(m.CAFile)
	if err != nil {
		return nil, err
	}

	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		RootCAs:      caPool,
		ServerName:   m.ServerName,
		MinVersion:   tls.VersionTLS13,
	}, nil
}

func (m MTLSConfig) BuildServerTLS() (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(m.CertFile, m.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("load server cert/key: %w", err)
	}

	caPool, err := loadCAPool(m.CAFile)
	if err != nil {
		return nil, err
	}

	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientCAs:    caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS13,
	}, nil
}

func loadCAPool(caFile string) (*x509.CertPool, error) {
	pemBytes, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("read ca file: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, errors.New("append ca certs failed")
	}
	return pool, nil
}
