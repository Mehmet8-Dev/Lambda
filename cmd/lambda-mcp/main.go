package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/Mehmet8-Dev/Lambda/internal/mcp"
)

func main() {
	defaultControl := os.Getenv("LAMBDA_CONTROL_URL")
	if defaultControl == "" {
		defaultControl = "http://127.0.0.1:9090"
	}
	controlURL := flag.String("control", defaultControl, "Master Control HTTP(S) URL")
	tokenInline := flag.String("control-token", "", "Control API Bearer token (or LAMBDA_CONTROL_TOKEN env)")
	tokenFile := flag.String("control-token-file", "", "file containing Control API Bearer token")
	caFile := flag.String("ca", "", "CA certificate for HTTPS/mTLS Control API")
	certFile := flag.String("control-cert", "", "client TLS certificate for Control API mTLS")
	keyFile := flag.String("control-key", "", "client TLS key for Control API mTLS")
	sni := flag.String("control-sni", "", "TLS ServerName override for HTTPS Control API")
	insecure := flag.Bool("insecure", false, "skip TLS verification (dev/lab only)")
	printSnippet := flag.String("print-client-config", "", "print MCP config snippet (claude_code, cursor, antigravity, codex) and exit")
	flag.Parse()

	if *printSnippet != "" {
		exe, _ := os.Executable()
		fmt.Print(mcp.ClientSnippet(*printSnippet, exe, *controlURL, *tokenFile))
		return
	}

	token, err := mcp.ReadToken(*tokenInline, *tokenFile)
	if err != nil {
		log.Fatalf("read control token: %v", err)
	}

	tlsCfg, err := buildTLSConfig(*caFile, *certFile, *keyFile, *sni, *insecure)
	if err != nil {
		log.Fatalf("tls config: %v", err)
	}

	srv := mcp.NewServer(mcp.ClientConfig{
		ControlURL:  *controlURL,
		BearerToken: token,
		TLSConfig:   tlsCfg,
	})

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := srv.ServeStdio(ctx, os.Stdin, os.Stdout); err != nil && ctx.Err() == nil {
		log.Fatalf("mcp stdio exit: %v", err)
	}
}

func buildTLSConfig(caFile, certFile, keyFile, sni string, insecure bool) (*tls.Config, error) {
	cfg := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		ServerName:         strings.TrimSpace(sni),
		InsecureSkipVerify: insecure,
	}
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("invalid CA PEM: %s", caFile)
		}
		cfg.RootCAs = pool
	}
	if certFile != "" || keyFile != "" {
		if certFile == "" || keyFile == "" {
			return nil, fmt.Errorf("both -control-cert and -control-key are required")
		}
		cert, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, err
		}
		cfg.Certificates = []tls.Certificate{cert}
	}
	return cfg, nil
}
