package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Mehmet8-Dev/Lambda/internal/discovery"
	"github.com/Mehmet8-Dev/Lambda/internal/edge"
	"github.com/Mehmet8-Dev/Lambda/internal/proxy"
	"github.com/Mehmet8-Dev/Lambda/internal/telemetry"
	"github.com/Mehmet8-Dev/Lambda/internal/transport"
)

func main() {
	target := flag.String("master", "127.0.0.1:8443", "master address")
	mastersCSV := flag.String("masters", "", "comma-separated Master gRPC addresses for multi-master failover")
	discoverySRV := flag.String("discovery-srv", "", "optional DNS SRV record (e.g. _lambda-master._tcp.example.internal) to discover Masters")
	lanDiscover := flag.Bool("lan-discover", false, "discover Masters over UDP multicast/LAN before connecting")
	lanAddr := flag.String("lan-addr", discovery.DefaultLANAddr, "UDP multicast/broadcast address for LAN discovery")
	joinURL := flag.String("join", "", "Master Control HTTP(S) URL for zero-touch CSR enrollment")
	joinToken := flag.String("join-token", "", "one-time or limited-use join token for /api/v1/enroll")
	joinInsecure := flag.Bool("join-insecure", false, "skip TLS verification on initial /api/v1/enroll before CA is persisted")
	renewControlURL := flag.String("renew-control-url", "", "Master Control HTTP(S) URL for background mTLS cert auto-rekey (defaults to -join)")
	certRenewBefore := flag.Duration("cert-renew-before", 30*24*time.Hour, "renew Edge mTLS certificate when remaining lifetime is <= this duration")
	certRenewInterval := flag.Duration("cert-renew-interval", time.Hour, "interval to check Edge mTLS certificate expiry")
	slaveID := flag.String("id", "slave-01", "slave ID (or 'auto' for hostname-based ID)")
	cert := flag.String("cert", "certs/slave.crt", "slave cert")
	key := flag.String("key", "certs/slave.key", "slave key")
	ca := flag.String("ca", "certs/ca.crt", "CA cert")
	serverName := flag.String("sni", "lambda-master", "TLS server name")
	payloadKeyHex := flag.String("payload-key-hex", "", "optional 64-hex-character ChaCha20-Poly1305 payload key")
	payloadKeyFile := flag.String("payload-key-file", "", "file containing optional 64-hex-character payload key (preferred over command-line key)")
	dnsResolver := flag.String("dns-resolver", "", "custom DNS resolver address (for example 1.1.1.1:53)")
	dnsStatic := flag.String("dns-static", "", "comma-separated static mappings: host=IP,host2=IP")
	subscriptions := flag.String("subscribe", "", "comma-separated additional broker topics to subscribe to")

	edgeAddr := flag.String("edge-addr", "", "optional Edge HTTP/1.1+HTTP/2 listen address (e.g. :8444)")
	edgeQUICAddr := flag.String("edge-quic-addr", "", "optional Edge HTTP/3 UDP listen address (defaults to -edge-addr)")
	edgeP2PAddr := flag.String("edge-p2p-addr", "", "optional Edge internal mTLS P2P cache listen address (e.g. :9443)")
	edgeMetricsAddr := flag.String("edge-metrics-addr", "", "optional Edge local Prometheus /metrics listen address (e.g. 127.0.0.1:9100)")
	advertiseEdgeAddr := flag.String("advertise-edge-addr", "", "optional public host:port advertised to Control Plane and Router")
	advertiseQUICAddr := flag.String("advertise-quic-addr", "", "optional public host:port advertised for HTTP/3")
	advertiseP2PAddr := flag.String("advertise-p2p-addr", "", "optional public host:port advertised for P2P cache mesh")
	edgeHTTP3 := flag.Bool("edge-http3", true, "enable HTTP/3 (QUIC) when -edge-addr and TLS are enabled")
	edgeTLS := flag.Bool("edge-tls", true, "enable TLS on Edge HTTP server")
	edgeCert := flag.String("edge-cert", "", "optional TLS certificate for Edge server (defaults to -cert)")
	edgeKey := flag.String("edge-key", "", "optional TLS key for Edge server (defaults to -key)")
	acmeDomains := flag.String("acme-domains", "", "comma-separated domains for Let's Encrypt ACME TLS")
	acmeEmail := flag.String("acme-email", "", "contact email for Let's Encrypt ACME registration")
	acmeCacheDir := flag.String("acme-cache-dir", "certs/acme-cache", "directory to persist ACME certificates")
	acmeHTTPAddr := flag.String("acme-http-addr", "", "optional HTTP-01 challenge listen address (e.g. :80)")
	region := flag.String("region", "default", "edge geographic region (e.g. tr, de, nl)")
	cacheDir := flag.String("cache-dir", "", "optional disk cache directory")
	cacheMemMB := flag.Int64("cache-mem-mb", 64, "RAM cache budget in MiB")
	cacheMemObjMB := flag.Int64("cache-mem-object-mb", 1, "max object size cached in RAM before disk streaming (MiB)")
	cacheDiskMB := flag.Int64("cache-disk-mb", 512, "disk cache budget in MiB")
	maxObjectMB := flag.Int64("max-object-mb", 4096, "max fetchable/cacheable object size in MiB")
	rateLimitRPS := flag.Float64("rate-limit-rps", 0, "per-IP request rate limit (0 disables rate limiting)")
	rateLimitBurst := flag.Int("rate-limit-burst", 0, "per-IP rate limit burst capacity")
	blockedIPs := flag.String("blocked-ips", "", "comma-separated blocked client IPs or CIDRs")
	blockedUAs := flag.String("blocked-user-agents", "", "comma-separated blocked User-Agent substrings")
	trustProxyHeaders := flag.Bool("trust-proxy-headers", false, "trust X-Forwarded-For / X-Real-IP for rate limiting")
	trustedProxies := flag.String("trusted-proxies", "", "comma-separated CIDR/IP allowlist of proxies permitted to forward client IP headers")
	enableWAF := flag.Bool("waf", true, "enable lightweight Edge WAF rules when -edge-addr is active")
	blockPrivateOrigins := flag.Bool("block-private-origins", false, "block Origin fetches resolving to private, loopback, or metadata IPs at connect time")
	regionAwareP2P := flag.Bool("region-aware-p2p", false, "prefer same-region peers for P2P Origin Shield before cross-region fallback")
	logFormat := flag.String("log-format", "text", "log format: text or json")
	flag.Parse()
	telemetry.ConfigureLogger(*logFormat)

	resolvedKey, err := resolvePayloadKeyHex(*payloadKeyFile, *payloadKeyHex)
	if err != nil {
		log.Fatalf("payload key: %v", err)
	}
	*payloadKeyHex = resolvedKey
	staticMap, err := transport.ParseStaticMap(*dnsStatic)
	if err != nil {
		log.Fatalf("dns static map: %v", err)
	}

	*slaveID = resolveSlaveID(*slaveID)
	var discoveredMasters []string
	if *joinURL != "" && *joinToken != "" {
		eCtx, eCancel := context.WithTimeout(context.Background(), 15*time.Second)
		res, enrollErr := discovery.Enroll(eCtx, discovery.EnrollConfig{
			ControlURL:         *joinURL,
			JoinToken:          *joinToken,
			EdgeID:             *slaveID,
			Region:             *region,
			CertOut:            *cert,
			KeyOut:             *key,
			CAOut:              *ca,
			CAFile:             *ca,
			InsecureSkipVerify: *joinInsecure,
		})
		eCancel()
		if enrollErr != nil {
			log.Fatalf("zero-touch enroll: %v", enrollErr)
		}
		if *region == "default" && res.Region != "" {
			*region = res.Region
		}
		for _, m := range res.Masters {
			if m.Addr != "" {
				discoveredMasters = append(discoveredMasters, m.Addr)
			}
		}
		log.Printf("[slave %s] enrolled in region=%s masters=%d", *slaveID, *region, len(discoveredMasters))
	}

	if *lanDiscover {
		lCtx, lCancel := context.WithTimeout(context.Background(), 2*time.Second)
		found, lanErr := discovery.DiscoverMastersLAN(lCtx, *lanAddr, 1500*time.Millisecond)
		lCancel()
		if lanErr != nil {
			log.Printf("[slave] LAN discovery error: %v", lanErr)
		} else {
			for _, m := range found {
				discoveredMasters = append(discoveredMasters, m.GRPCAddr)
			}
		}
	}

	seedInputs := append([]string{*target, *mastersCSV}, discoveredMasters...)
	sCtx, sCancel := context.WithTimeout(context.Background(), 5*time.Second)
	resolvedMasters, srvErr := discovery.ResolveMasterSeeds(sCtx, seedInputs, *discoverySRV)
	sCancel()
	if srvErr != nil {
		log.Printf("[slave] DNS SRV discovery warning: %v", srvErr)
	}
	if len(resolvedMasters) == 0 {
		resolvedMasters = []string{*target}
	}

	effectiveRenewURL := strings.TrimSpace(*renewControlURL)
	if effectiveRenewURL == "" {
		effectiveRenewURL = strings.TrimSpace(*joinURL)
	}

	rt, err := edge.NewRuntime(edge.Config{
		MasterAddr:          resolvedMasters[0],
		MasterAddrs:         resolvedMasters,
		SlaveID:             *slaveID,
		Region:              *region,
		CertFile:            *cert,
		KeyFile:             *key,
		CAFile:              *ca,
		ServerName:          *serverName,
		PayloadKeyHex:       *payloadKeyHex,
		DNSConfig:           transport.DNSConfig{ResolverAddr: *dnsResolver, Timeout: 3 * time.Second, StaticMap: staticMap},
		Subscriptions:       edge.SplitCSV(*subscriptions),
		EdgeHTTPAddr:        *edgeAddr,
		EdgeQUICAddr:        *edgeQUICAddr,
		EdgeP2PAddr:         *edgeP2PAddr,
		EdgeMetricsAddr:     *edgeMetricsAddr,
		AdvertiseHTTPAddr:   *advertiseEdgeAddr,
		AdvertiseQUICAddr:   *advertiseQUICAddr,
		AdvertiseP2PAddr:    *advertiseP2PAddr,
		EnableHTTP3:         *edgeHTTP3,
		EnableEdgeTLS:       *edgeTLS,
		EdgeCertFile:        *edgeCert,
		EdgeKeyFile:         *edgeKey,
		ACMEDomains:         edge.SplitCSV(*acmeDomains),
		ACMEEmail:           *acmeEmail,
		ACMECacheDir:        *acmeCacheDir,
		ACMEHTTPAddr:        *acmeHTTPAddr,
		CacheDir:            *cacheDir,
		CacheMemBytes:       (*cacheMemMB) << 20,
		CacheMemObjectBytes: (*cacheMemObjMB) << 20,
		CacheDiskBytes:      (*cacheDiskMB) << 20,
		MaxFetchBytes:       (*maxObjectMB) << 20,
		BlockPrivateOrigins: *blockPrivateOrigins,
		RegionAwareP2P:      *regionAwareP2P,
		RenewControlURL:     effectiveRenewURL,
		RenewBefore:         *certRenewBefore,
		RenewInterval:       *certRenewInterval,
		RenewInsecure:       *joinInsecure,
		Security: proxy.SecurityConfig{
			RateLimitRPS:      *rateLimitRPS,
			RateLimitBurst:    *rateLimitBurst,
			BlockedIPs:        edge.SplitCSV(*blockedIPs),
			BlockedUserAgents: edge.SplitCSV(*blockedUAs),
			TrustProxyHeaders: *trustProxyHeaders,
			TrustedProxyCIDRs: edge.SplitCSV(*trustedProxies),
			EnableWAF:         *enableWAF,
		},
	})
	if err != nil {
		log.Fatalf("runtime init: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := rt.Run(ctx); err != nil {
		log.Fatalf("runtime exit: %v", err)
	}
}

func resolvePayloadKeyHex(keyFile, keyHex string) (string, error) {
	if keyFile == "" {
		return strings.TrimSpace(keyHex), nil
	}
	if keyHex != "" {
		return "", errors.New("use only one of payload-key-file and payload-key-hex")
	}
	raw, err := os.ReadFile(keyFile)
	if err != nil {
		return "", err
	}
	val := strings.TrimSpace(string(raw))
	if val == "" {
		return "", errors.New("payload key file is empty")
	}
	return val, nil
}

func resolveSlaveID(raw string) string {
	s := strings.TrimSpace(raw)
	if s != "" && !strings.EqualFold(s, "auto") {
		return s
	}
	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "node"
	}
	return "edge-" + host
}
