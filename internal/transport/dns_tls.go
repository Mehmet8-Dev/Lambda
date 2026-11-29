package transport

import (
	 "context"
	 "crypto/tls"
	 "crypto/x509"
	 "errors"
	 "fmt"
	 "net"
	 "os"
	 "time"
)

type DNSConfig struct {
	ResolverAddr string
	Timeout time.Duration
	StaticMap map[string]string

}

func NewCustomResolver(cfg DNSConfig) (*net.Resolver, error) {
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 3 * time.Second
	}

	dialer := &net.Dialer{Timeout: timeout}

	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
				target := adress
				if cfg.ResolverAddr != ""{
					target = cfg.ResolverAddr

				}
				return dialer.DialContext(ctx, "udp", target)
		},		
	}
}


func (c DNSConfig) LookupHost(ctx context.context, host string) ([]string,error) {
	if ips, ok := c.StaticMap[host]; ok && len(ips) > 0{
			return ips, nil
		}  
		return NewCustomResolver(c)LookupHost(ctx,host)
}

type MTLSsConfig struct{
		CertFile string
		KeyFile string
		CAFile string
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
