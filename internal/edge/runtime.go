package edge

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	v1 "github.com/Mehmet8-Dev/Lambda/api/control/v1"
	"github.com/Mehmet8-Dev/Lambda/internal/authentication"
	"github.com/Mehmet8-Dev/Lambda/internal/cache"
	"github.com/Mehmet8-Dev/Lambda/internal/discovery"
	codec "github.com/Mehmet8-Dev/Lambda/internal/protocol"
	"github.com/Mehmet8-Dev/Lambda/internal/proxy"
	"github.com/Mehmet8-Dev/Lambda/internal/storage"
	"github.com/Mehmet8-Dev/Lambda/internal/transport"
	"github.com/Mehmet8-Dev/Lambda/pkg/protocol"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

// Config defines all Control Plane and optional Edge Data Plane settings for a Slave/Edge node.
type Config struct {
	MasterAddr    string
	MasterAddrs   []string
	SlaveID       string
	Region        string
	CertFile      string
	KeyFile       string
	CAFile        string
	ServerName    string
	PayloadKeyHex string
	DNSConfig     transport.DNSConfig
	Subscriptions []string

	EdgeHTTPAddr      string
	EdgeQUICAddr      string
	EdgeP2PAddr       string
	EdgeMetricsAddr   string
	AdvertiseHTTPAddr string
	AdvertiseQUICAddr string
	AdvertiseP2PAddr  string
	EnableHTTP3       bool
	EnableEdgeTLS     bool
	EdgeCertFile      string
	EdgeKeyFile       string

	ACMEDomains  []string
	ACMEEmail    string
	ACMECacheDir string
	ACMEHTTPAddr string

	CacheDir             string
	CacheMemBytes        int64
	CacheMemObjectBytes  int64
	CacheDiskBytes       int64
	MaxFetchBytes        int64
	BlockPrivateOrigins  bool
	RegionAwareP2P       bool
	RenewControlURL      string
	RenewBefore          time.Duration
	RenewInterval        time.Duration
	RenewInsecure        bool
	Security             proxy.SecurityConfig
}

// Runtime manages the node lifecycle: Data Plane HTTP/H2/H3/P2P servers and Control Plane gRPC stream.
type Runtime struct {
	cfg          Config
	nodeCert     *authentication.ReloadableCert
	controlTLS   *tls.Config
	payloadCodec *codec.PayloadCodec
	cacheStore   *cache.Store
	edgeSrv      *proxy.EdgeServer
	backoff      *authentication.Backoff

	mastersMu   sync.RWMutex
	masterAddrs []string
	masterIdx   int
}

func dedupAddrs(addrs []string) []string {
	seen := make(map[string]struct{}, len(addrs))
	var out []string
	for _, a := range addrs {
		a = strings.TrimSpace(a)
		if a == "" {
			continue
		}
		if _, ok := seen[a]; !ok {
			seen[a] = struct{}{}
			out = append(out, a)
		}
	}
	return out
}

func NewRuntime(cfg Config) (*Runtime, error) {
	seeds := dedupAddrs(append([]string{cfg.MasterAddr}, cfg.MasterAddrs...))
	if len(seeds) == 0 {
		return nil, errors.New("at least one master address is required")
	}
	cfg.MasterAddr = seeds[0]
	cfg.MasterAddrs = seeds

	nodeCert, err := authentication.NewReloadableCert(cfg.CertFile, cfg.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("load node cert: %w", err)
	}
	controlTLS, err := authentication.LoadReloadableSlaveTLSConfig(nodeCert, cfg.CAFile, cfg.ServerName)
	if err != nil {
		return nil, fmt.Errorf("control tls config: %w", err)
	}
	payloadCodec, err := codec.NewPayloadCodecFromHex(cfg.PayloadKeyHex)
	if err != nil {
		return nil, fmt.Errorf("payload codec: %w", err)
	}

	rt := &Runtime{
		cfg:          cfg,
		nodeCert:     nodeCert,
		controlTLS:   controlTLS,
		payloadCodec: payloadCodec,
		backoff:      authentication.NewBackoff(300*time.Millisecond, 30*time.Second),
		masterAddrs:  seeds,
	}

	if cfg.EdgeHTTPAddr != "" {
		if err := rt.initEdgeServer(); err != nil {
			return nil, err
		}
	}
	return rt, nil
}

func (r *Runtime) initEdgeServer() error {
	diskDir := r.cfg.CacheDir
	if diskDir == "" {
		diskDir = fmt.Sprintf("%s/lambda-cache-%s", os.TempDir(), r.cfg.SlaveID)
	}
	cs, err := cache.NewStore(cache.Config{
		MaxMemoryBytes:       r.cfg.CacheMemBytes,
		MemoryObjectMaxBytes: r.cfg.CacheMemObjectBytes,
		MaxDiskBytes:         r.cfg.CacheDiskBytes,
		DiskDir:              diskDir,
	})
	if err != nil {
		return fmt.Errorf("cache init: %w", err)
	}
	r.cacheStore = cs

	eCert, eKey := r.cfg.EdgeCertFile, r.cfg.EdgeKeyFile
	if eCert == "" {
		eCert = r.cfg.CertFile
	}
	if eKey == "" {
		eKey = r.cfg.KeyFile
	}

	var (
		edgeServerTLS *tls.Config
		p2pServerTLS  *tls.Config
		p2pClientTLS  *tls.Config
		acmeMgr       *authentication.ACMEManager
	)
	if r.cfg.EnableEdgeTLS {
		if len(r.cfg.ACMEDomains) > 0 || r.cfg.ACMEEmail != "" {
			// Never leak the internal cluster mTLS certificate as a public ACME fallback.
			var fallback *tls.Certificate
			if r.cfg.EdgeCertFile != "" && r.cfg.EdgeKeyFile != "" {
				if kp, err := tls.LoadX509KeyPair(r.cfg.EdgeCertFile, r.cfg.EdgeKeyFile); err == nil {
					fallback = &kp
				}
			}
			acmeMgr, err = authentication.NewACMEManager(authentication.ACMEConfig{
				Domains:  r.cfg.ACMEDomains,
				Email:    r.cfg.ACMEEmail,
				CacheDir: r.cfg.ACMECacheDir,
				DynamicHostCheck: func(host string) bool {
					return r.edgeSrv != nil && r.edgeSrv.HasOriginHost(host)
				},
				FallbackCert: fallback,
			})
			if err != nil {
				_ = cs.Close()
				return fmt.Errorf("acme init: %w", err)
			}
			edgeServerTLS = acmeMgr.TLSConfig()
		} else if r.cfg.EdgeCertFile == "" && r.cfg.EdgeKeyFile == "" {
			edgeServerTLS, err = authentication.LoadReloadableEdgeServerTLSConfig(r.nodeCert, r.cfg.CAFile, false)
			if err != nil {
				_ = cs.Close()
				return fmt.Errorf("edge tls config: %w", err)
			}
		} else {
			edgeServerTLS, err = authentication.LoadEdgeServerTLSConfig(eCert, eKey, r.cfg.CAFile, false)
			if err != nil {
				_ = cs.Close()
				return fmt.Errorf("edge tls config: %w", err)
			}
		}
	}

	if r.cfg.EdgeP2PAddr != "" {
		p2pServerTLS, err = authentication.LoadReloadableEdgeServerTLSConfig(r.nodeCert, r.cfg.CAFile, true)
		if err != nil {
			_ = cs.Close()
			return fmt.Errorf("p2p server tls config: %w", err)
		}
		p2pClientTLS, err = authentication.LoadReloadableEdgePeerClientTLSConfig(r.nodeCert, r.cfg.CAFile)
		if err != nil {
			_ = cs.Close()
			return fmt.Errorf("p2p client tls config: %w", err)
		}
	}

	r.edgeSrv = proxy.NewEdgeServer(proxy.EdgeConfig{
		ID:                r.cfg.SlaveID,
		Region:            r.cfg.Region,
		HTTPAddr:          r.cfg.EdgeHTTPAddr,
		QUICAddr:          r.cfg.EdgeQUICAddr,
		P2PAddr:           r.cfg.EdgeP2PAddr,
		MetricsAddr:       r.cfg.EdgeMetricsAddr,
		AdvertiseHTTPAddr: r.cfg.AdvertiseHTTPAddr,
		AdvertiseQUICAddr: r.cfg.AdvertiseQUICAddr,
		AdvertiseP2PAddr:  r.cfg.AdvertiseP2PAddr,
		EnableHTTP3:       r.cfg.EnableHTTP3 && r.cfg.EnableEdgeTLS,
		EdgeTLS:           edgeServerTLS,
		ACME:              acmeMgr,
		ACMEHTTPAddr:      r.cfg.ACMEHTTPAddr,
		P2PServerTLS:      p2pServerTLS,
		P2PClientTLS:      p2pClientTLS,
		MaxFetchBytes:       r.cfg.MaxFetchBytes,
		BlockPrivateOrigins: r.cfg.BlockPrivateOrigins,
		RegionAwareP2P:      r.cfg.RegionAwareP2P,
		Security:            r.cfg.Security,
	}, cs)
	return nil
}

// Run starts the Edge Data Plane (if configured) and maintains the Control Plane session until ctx ends.
func (r *Runtime) Run(ctx context.Context) error {
	if r.edgeSrv != nil {
		if err := r.edgeSrv.Start(); err != nil {
			return fmt.Errorf("edge start: %w", err)
		}
		log.Printf("[edge %s] data plane active region=%s http=%s quic=%s p2p=%s",
			r.cfg.SlaveID, r.cfg.Region, r.edgeSrv.HTTPAddr(), r.edgeSrv.QUICAddr(), r.edgeSrv.P2PAddr())
		defer func() {
			shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = r.edgeSrv.Shutdown(shutCtx)
		}()
	} else if r.cacheStore != nil {
		defer r.cacheStore.Close()
	}

	if r.cfg.RenewControlURL != "" {
		go r.runCertRenewer(ctx)
	}

	fastAttempts := 0
	for ctx.Err() == nil {
		sessionStart := time.Now()
		if err := r.runSession(ctx); err != nil && ctx.Err() == nil {
			log.Printf("[slave] session ended: %v", err)
		}
		if ctx.Err() != nil {
			break
		}
		// If the session was established for >= 2s, reset fast-failover streak.
		if time.Since(sessionStart) >= 2*time.Second {
			fastAttempts = 0
		}
		if masterCount := len(r.MasterAddrs()); masterCount > 1 && fastAttempts < masterCount-1 {
			fastAttempts++
			continue
		}
		fastAttempts = 0
		if err := r.backoff.Wait(ctx); err != nil {
			break
		}
	}
	return nil
}

func (r *Runtime) runCertRenewer(ctx context.Context) {
	interval := r.cfg.RenewInterval
	if interval <= 0 {
		interval = time.Hour
	}
	renewBefore := r.cfg.RenewBefore
	if renewBefore <= 0 {
		renewBefore = 30 * 24 * time.Hour
	}
	_ = r.checkAndRenewCert(ctx, renewBefore)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := r.checkAndRenewCert(ctx, renewBefore); err != nil {
				log.Printf("[slave %s] certificate auto-rekey check failed: %v", r.cfg.SlaveID, err)
			}
		}
	}
}

func (r *Runtime) checkAndRenewCert(ctx context.Context, renewBefore time.Duration) error {
	if r.cfg.RenewControlURL == "" {
		return nil
	}
	need, _, err := authentication.NeedsRenewal(r.cfg.CertFile, renewBefore)
	if err != nil || !need {
		return err
	}
	rCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	exp, err := discovery.RenewCertificate(rCtx, discovery.RenewConfig{
		ControlURL:         r.cfg.RenewControlURL,
		EdgeID:             r.cfg.SlaveID,
		CertFile:           r.cfg.CertFile,
		KeyFile:            r.cfg.KeyFile,
		CAFile:             r.cfg.CAFile,
		InsecureSkipVerify: r.cfg.RenewInsecure,
	})
	if err != nil {
		return err
	}
	if err := r.nodeCert.ReloadFromFiles(r.cfg.CertFile, r.cfg.KeyFile); err != nil {
		return err
	}
	log.Printf("[slave %s] rotated mTLS leaf certificate in-place (new expiry=%s)", r.cfg.SlaveID, exp.Format(time.RFC3339))
	return nil
}

func (r *Runtime) nextMasterAddr() string {
	r.mastersMu.Lock()
	defer r.mastersMu.Unlock()
	if len(r.masterAddrs) == 0 {
		return r.cfg.MasterAddr
	}
	addr := r.masterAddrs[r.masterIdx%len(r.masterAddrs)]
	r.masterIdx++
	return addr
}

// UpdateMasters updates the live Master failover address list from master_sync envelopes.
func (r *Runtime) UpdateMasters(masters []protocol.MasterNodeInfo) {
	var addrs []string
	for _, m := range masters {
		if (m.Status == "" || m.Status == "online") && strings.TrimSpace(m.Addr) != "" {
			addrs = append(addrs, m.Addr)
		}
	}
	addrs = dedupAddrs(addrs)
	if len(addrs) == 0 {
		return
	}
	r.mastersMu.Lock()
	r.masterAddrs = addrs
	r.mastersMu.Unlock()
}

// MasterAddrs returns the current list of Master addresses configured for failover.
func (r *Runtime) MasterAddrs() []string {
	r.mastersMu.RLock()
	defer r.mastersMu.RUnlock()
	return append([]string(nil), r.masterAddrs...)
}

func (r *Runtime) runSession(ctx context.Context) error {
	targetMaster := r.nextMasterAddr()
	conn, err := grpc.NewClient(
		targetMaster,
		grpc.WithTransportCredentials(credentials.NewTLS(r.controlTLS)),
		grpc.WithContextDialer(transport.NewDialContext(r.cfg.DNSConfig)),
	)
	if err != nil {
		return fmt.Errorf("dial: %w", err)
	}
	defer conn.Close()

	sessCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	stream, err := v1.NewControlServiceClient(conn).Stream(sessCtx)
	if err != nil {
		return fmt.Errorf("open stream: %w", err)
	}

	outCh := make(chan protocol.Envelope, 64)
	errCh := make(chan error, 1)

	// Single writer goroutine: gRPC-Go does not allow concurrent Send calls.
	go func() {
		for {
			select {
			case <-sessCtx.Done():
				return
			case env := <-outCh:
				if r.payloadCodec != nil && r.payloadCodec.Enabled && env.Type != protocol.TypeRegister && len(env.Payload) > 0 {
					aad := []byte(env.SenderID + ":" + string(env.Type))
					payload, err := r.payloadCodec.Encrypt(env.Payload, aad)
					if err != nil {
						errCh <- fmt.Errorf("encrypt payload: %w", err)
						return
					}
					env.Payload = payload
				}
				if err := stream.Send(transport.ToProto(&env)); err != nil {
					errCh <- err
					return
				}
			}
		}
	}()

	reg := protocol.NewEnvelope(protocol.TypeRegister, r.cfg.SlaveID, "", nil)
	regHeaders := map[string]string{
		"capabilities": "ping,health_check,sys_info,origin_sync,purge_cache,config_sync,security_sync",
		"region":       r.cfg.Region,
	}
	if r.edgeSrv != nil {
		if addr := r.edgeSrv.HTTPAddr(); addr != "" {
			regHeaders["edge_http_addr"] = addr
			regHeaders["peer_addr"] = addr
		}
		if addr := r.edgeSrv.QUICAddr(); addr != "" {
			regHeaders["edge_quic_addr"] = addr
		}
		if addr := r.edgeSrv.P2PAddr(); addr != "" {
			regHeaders["edge_p2p_addr"] = addr
		}
	}
	reg.Headers = regHeaders
	outCh <- *reg
	for _, topic := range r.cfg.Subscriptions {
		outCh <- *protocol.NewEnvelope(protocol.TypeSubscribe, r.cfg.SlaveID, topic, nil)
	}
	r.backoff.Reset()

	// Heartbeat loop carrying live EdgeTelemetry when Data Plane is active.
	go func() {
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-sessCtx.Done():
				return
			case <-ticker.C:
				var hbPayload []byte
				if r.edgeSrv != nil {
					hbPayload, _ = json.Marshal(r.edgeSrv.Telemetry())
				}
				select {
				case outCh <- *protocol.NewEnvelope(protocol.TypeHearthbeat, r.cfg.SlaveID, "", hbPayload):
				default:
				}
			}
		}
	}()

	cachePeers := newPeerCache()
	for {
		pbEnv, err := stream.Recv()
		if err != nil {
			return err
		}
		env := transport.FromProto(pbEnv)
		if r.payloadCodec != nil && r.payloadCodec.Enabled && len(env.Payload) > 0 {
			aad := []byte(env.SenderID + ":" + string(env.Type))
			payload, err := r.payloadCodec.Decrypt(env.Payload, aad)
			if err != nil {
				return fmt.Errorf("decrypt payload: %w", err)
			}
			env.Payload = payload
		}
		switch env.Type {
		case protocol.TypeAck:
			if env.Headers["event"] == "peer_list" {
				if err := cachePeers.Replace(env.Payload); err != nil {
					log.Printf("[slave] invalid peer list: %v", err)
				} else {
					if r.edgeSrv != nil {
						r.edgeSrv.UpdatePeers(cachePeers.List())
					}
					log.Printf("[slave] peer cache updated: %d peers", cachePeers.Len())
				}
			}
		case protocol.TypeTask:
			action := env.Headers["action"]
			log.Printf("[slave] task received id=%s action=%s", env.ID, action)
			ack := protocol.NewEnvelope(protocol.TypeAck, r.cfg.SlaveID, "", nil)
			ack.CorrID = env.ID
			ack.Headers = map[string]string{"event": "task_received"}
			select {
			case outCh <- *ack:
			case <-sessCtx.Done():
				return sessCtx.Err()
			}
			var resultPayload []byte
			if action == protocol.ActionMasterSync {
				var ml protocol.MasterListPayload
				if err := json.Unmarshal(env.Payload, &ml); err == nil {
					r.UpdateMasters(ml.Masters)
					resultPayload, _ = json.Marshal(map[string]any{"masters": len(r.MasterAddrs())})
				} else {
					resultPayload = []byte(`{"masters":0}`)
				}
			} else {
				resultPayload = HandleAction(action, env.Payload, r.edgeSrv)
			}
			res := protocol.NewEnvelope(protocol.TypeResult, r.cfg.SlaveID, env.Topic, resultPayload)
			res.CorrID = env.ID
			select {
			case outCh <- *res:
			case <-sessCtx.Done():
				return sessCtx.Err()
			}
		}
		select {
		case err := <-errCh:
			return err
		default:
		}
	}
}

// HandleAction executes a control-plane command on the Slave/Edge node.
func HandleAction(action string, payload []byte, edgeSrv *proxy.EdgeServer) []byte {
	switch action {
	case protocol.ActionOriginSync:
		if edgeSrv != nil && len(payload) > 0 {
			var rules []protocol.OriginRule
			if err := json.Unmarshal(payload, &rules); err == nil {
				edgeSrv.UpdateOrigins(rules)
				b, _ := json.Marshal(map[string]any{"synced_origins": len(rules)})
				return b
			}
		}
		return []byte(`{"synced_origins":0}`)
	case protocol.ActionPurgeCache:
		if edgeSrv != nil && len(payload) > 0 {
			var req protocol.PurgeRequest
			if err := json.Unmarshal(payload, &req); err == nil {
				purged := edgeSrv.HandlePurge(req)
				b, _ := json.Marshal(map[string]any{"purged": purged})
				return b
			}
		}
		return []byte(`{"purged":0}`)
	case protocol.ActionSecuritySync:
		if edgeSrv != nil && len(payload) > 0 {
			var bans protocol.SecuritySyncPayload
			if err := json.Unmarshal(payload, &bans); err == nil {
				edgeSrv.UpdateSecurityBans(bans)
				b, _ := json.Marshal(map[string]any{"blocked_ips": len(bans.BlockedIPs)})
				return b
			}
		}
		return []byte(`{"blocked_ips":0}`)
	case protocol.ActionConfigSync:
		if edgeSrv != nil && len(payload) > 0 {
			var cfg protocol.EdgeConfigPayload
			if err := json.Unmarshal(payload, &cfg); err == nil {
				edgeSrv.UpdateConfig(cfg)
				return []byte(`{"config_synced":true}`)
			}
		}
		return []byte(`{"config_synced":false}`)
	case protocol.ActionDrainEdge:
		if edgeSrv != nil && len(payload) > 0 {
			var dp protocol.EdgeDrainPayload
			if err := json.Unmarshal(payload, &dp); err == nil {
				if dp.SlaveID == "" || dp.SlaveID == edgeSrv.ID() {
					edgeSrv.SetDraining(dp.Draining)
					b, _ := json.Marshal(map[string]any{"draining": dp.Draining})
					return b
				}
				return []byte(`{"ignored":true}`)
			}
		}
		return []byte(`{"draining":false}`)
	case "ping":
		return []byte("pong")
	case "health_check":
		return []byte(`{"status":"healthy"}`)
	case "sys_info":
		host, _ := os.Hostname()
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		b, _ := json.Marshal(map[string]any{
			"host":       host,
			"goroutines": runtime.NumGoroutine(),
			"heap_bytes": ms.HeapAlloc,
			"cpus":       runtime.NumCPU(),
		})
		return b
	default:
		return []byte(`{"status":"ok"}`)
	}
}

type peerCache struct {
	mu    sync.RWMutex
	peers map[string]storage.PeerRecord
}

func newPeerCache() *peerCache { return &peerCache{peers: make(map[string]storage.PeerRecord)} }

func (c *peerCache) Replace(raw []byte) error {
	var peers []storage.PeerRecord
	if err := json.Unmarshal(raw, &peers); err != nil {
		return err
	}
	next := make(map[string]storage.PeerRecord, len(peers))
	for _, peer := range peers {
		next[peer.SlaveID] = peer
	}
	c.mu.Lock()
	c.peers = next
	c.mu.Unlock()
	return nil
}

func (c *peerCache) Len() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.peers)
}

func (c *peerCache) List() []storage.PeerRecord {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]storage.PeerRecord, 0, len(c.peers))
	for _, p := range c.peers {
		out = append(out, p)
	}
	return out
}

// SplitCSV parses a comma-separated CLI flag string into trimmed non-empty elements.
func SplitCSV(raw string) []string {
	var out []string
	for _, item := range strings.Split(raw, ",") {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}
