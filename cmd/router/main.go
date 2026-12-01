package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Mehmet8-Dev/Lambda/internal/routing"
	"github.com/Mehmet8-Dev/Lambda/internal/telemetry"
)

func main() {
	controlURL := flag.String("control", "http://127.0.0.1:9090", "master control HTTP URL (http:// or https://)")
	tokenFile := flag.String("control-token-file", "", "file containing bearer token for control API")
	controlCert := flag.String("control-cert", "", "optional client TLS certificate for Control Plane mTLS")
	controlKey := flag.String("control-key", "", "optional client TLS key for Control Plane mTLS")
	controlSNI := flag.String("control-sni", "", "optional TLS ServerName for https Control Plane")
	httpAddr := flag.String("http-addr", "127.0.0.1:8080", "L7 HTTP router listen address")
	httpMode := flag.String("mode", "redirect", "L7 router mode: redirect or proxy")
	dnsAddr := flag.String("dns-addr", "127.0.0.1:1053", "Geo/Latency DNS listen address (empty to disable)")
	dnsDomain := flag.String("domain", "cdn.example.local", "authoritative DNS domain")
	edgeTLS := flag.Bool("edge-tls", true, "whether edges serve HTTPS")
	caFile := flag.String("ca", "certs/ca.crt", "optional CA cert for probing TLS edges")
	subnets := flag.String("subnets", "", "comma-separated CIDR=region mappings (e.g. 10.1.0.0/16=tr,10.2.0.0/16=de)")
	geoipDB := flag.String("geoip-db", "", "optional path to MaxMind GeoLite2/MMDB database for IP-to-region routing")
	geoipMap := flag.String("geoip-map", "", "optional comma-separated country/continent=region overrides (e.g. gb=de,eu=nl,na=us)")
	syncInterval := flag.Duration("sync-interval", 3*time.Second, "control plane sync interval")
	probeInterval := flag.Duration("probe-interval", 5*time.Second, "edge RTT probe interval")
	logFormat := flag.String("log-format", "text", "log format: text or json")
	flag.Parse()
	telemetry.ConfigureLogger(*logFormat)

	var token string
	if *tokenFile != "" {
		raw, err := os.ReadFile(*tokenFile)
		if err != nil {
			log.Fatalf("read control token: %v", err)
		}
		token = strings.TrimSpace(string(raw))
	}

	var edgeClientTLS *tls.Config
	if *edgeTLS {
		edgeClientTLS = &tls.Config{MinVersion: tls.VersionTLS13}
		if *caFile != "" {
			if pem, err := os.ReadFile(*caFile); err == nil {
				pool := x509.NewCertPool()
				if pool.AppendCertsFromPEM(pem) {
					edgeClientTLS.RootCAs = pool
				}
			}
		}
	}

	controlClientTLS, err := buildControlClientTLS(*controlURL, *caFile, *controlCert, *controlKey, *controlSNI)
	if err != nil {
		log.Fatalf("control client tls: %v", err)
	}

	var geoResolver *routing.GeoIPResolver
	if *geoipDB != "" {
		geoResolver, err = routing.OpenGeoIP(*geoipDB, routing.ParseGeoMap(*geoipMap))
		if err != nil {
			log.Fatalf("open geoip db: %v", err)
		}
		defer geoResolver.Close()
		log.Printf("[router] loaded MaxMind GeoIP database: %s", *geoipDB)
	}

	r := routing.NewRouter(routing.Config{
		EdgeTLS:          *edgeTLS,
		EdgeClientTLS:    edgeClientTLS,
		ControlClientTLS: controlClientTLS,
		SubnetRegions:    parseSubnets(*subnets),
		GeoIP:            geoResolver,
	})

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// Initial sync + probe
	if err := r.SyncFromControlPlane(ctx, *controlURL, token); err != nil {
		log.Printf("[router] initial control sync error: %v", err)
	} else {
		r.ProbeEdges(ctx)
	}

	go func() {
		t := time.NewTicker(*syncInterval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if err := r.SyncFromControlPlane(ctx, *controlURL, token); err != nil {
					log.Printf("[router] sync error: %v", err)
				}
			}
		}
	}()

	go func() {
		t := time.NewTicker(*probeInterval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				r.ProbeEdges(ctx)
			}
		}
	}()

	if *dnsAddr != "" {
		dnsSrv := routing.NewDNSServer(r, *dnsDomain, 10)
		if err := dnsSrv.Start(*dnsAddr); err != nil {
			log.Fatalf("dns start: %v", err)
		}
		log.Printf("[router] Geo/Latency DNS listening on %s (domain=%s)", dnsSrv.Addr(), *dnsDomain)
		defer func() { _ = dnsSrv.Shutdown(context.Background()) }()
	}

	if *httpAddr != "" {
		srv := &http.Server{
			Addr:              *httpAddr,
			Handler:           r.HTTPHandler(*httpMode),
			ReadHeaderTimeout: 5 * time.Second,
		}
		go func() {
			log.Printf("[router] L7 HTTP router listening on %s (mode=%s)", *httpAddr, *httpMode)
			if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Fatalf("http router serve: %v", err)
			}
		}()
		defer func() {
			shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = srv.Shutdown(shutCtx)
		}()
	}

	<-ctx.Done()
	log.Println("[router] shutting down")
}

func parseSubnets(raw string) map[string]string {
	out := make(map[string]string)
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		cidr, reg, ok := strings.Cut(part, "=")
		if ok {
			out[strings.TrimSpace(cidr)] = strings.TrimSpace(reg)
		}
	}
	return out
}

func buildControlClientTLS(controlURL, caFile, certFile, keyFile, sni string) (*tls.Config, error) {
	if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(controlURL)), "https://") {
		return nil, nil
	}
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		ServerName: strings.TrimSpace(sni),
	}
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("invalid CA PEM for control client")
		}
		cfg.RootCAs = pool
	}
	if certFile != "" || keyFile != "" {
		if certFile == "" || keyFile == "" {
			return nil, errors.New("both -control-cert and -control-key must be set together")
		}
		cert, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, err
		}
		cfg.Certificates = []tls.Certificate{cert}
	}
	return cfg, nil
}
