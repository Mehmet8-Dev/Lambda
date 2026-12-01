package proxy

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Mehmet8-Dev/Lambda/internal/cache"
	"github.com/Mehmet8-Dev/Lambda/internal/scheduler"
	"github.com/Mehmet8-Dev/Lambda/internal/storage"
	"github.com/Mehmet8-Dev/Lambda/pkg/protocol"
)

const (
	headerPeerFetch  = "X-Lambda-Peer-Fetch"
	headerPeerMeta   = "X-Lambda-Cache-Meta"
	headerPeerStatus = "X-Lambda-Peer-Status"
)

type peerTransferMeta struct {
	Host       string      `json:"host"`
	Path       string      `json:"path"`
	Encoding   string      `json:"encoding"`
	StatusCode int         `json:"status_code"`
	Headers    http.Header `json:"headers"`
	ETag       string      `json:"etag,omitempty"`
	CreatedAt  time.Time   `json:"created_at"`
	ExpiresAt  time.Time   `json:"expires_at"`
	StaleUntil time.Time   `json:"stale_until"`
}

func (e *EdgeServer) UpdatePeers(peers []storage.PeerRecord) {
	peerMap := make(map[string]storage.PeerRecord, len(peers))
	ids := make([]string, 0, len(peers))
	var regionIDs []string
	for _, p := range peers {
		if p.SlaveID == "" {
			continue
		}
		// Include only edges advertising a P2P endpoint (or self).
		if p.EdgeP2PAddr != "" || p.SlaveID == e.cfg.ID {
			peerMap[p.SlaveID] = p
			ids = append(ids, p.SlaveID)
			if e.cfg.Region != "" && strings.EqualFold(strings.TrimSpace(p.Region), strings.TrimSpace(e.cfg.Region)) {
				regionIDs = append(regionIDs, p.SlaveID)
			}
		}
	}
	ring := scheduler.NewHashRing(ids)
	var regRing *scheduler.HashRing
	if len(regionIDs) >= 2 {
		regRing = scheduler.NewHashRing(regionIDs)
	}

	e.peerMu.Lock()
	e.peerMap = peerMap
	e.hashRing = ring
	e.regionRing = regRing
	e.regionPeerCount = len(regionIDs)
	e.peerMu.Unlock()
	e.guard.SetActiveEdges(len(ids))
}

func (e *EdgeServer) selectOwnerPeer(cacheKey string) (storage.PeerRecord, bool) {
	e.peerMu.RLock()
	ring := e.hashRing
	regRing := e.regionRing
	regCount := e.regionPeerCount
	peerMap := e.peerMap
	e.peerMu.RUnlock()

	if e.cfg.RegionAwareP2P && regRing != nil && regCount >= 2 {
		if ownerID, err := regRing.Get(cacheKey); err == nil {
			if ownerID == e.cfg.ID {
				return storage.PeerRecord{}, false
			}
			if peer, ok := peerMap[ownerID]; ok && peer.EdgeP2PAddr != "" {
				return peer, true
			}
		}
	}

	if ring == nil || len(peerMap) <= 1 {
		return storage.PeerRecord{}, false
	}
	ownerID, err := ring.Get(cacheKey)
	if err != nil || ownerID == "" || ownerID == e.cfg.ID {
		return storage.PeerRecord{}, false
	}
	peer, ok := peerMap[ownerID]
	if !ok || peer.EdgeP2PAddr == "" {
		return storage.PeerRecord{}, false
	}
	return peer, true
}

func (e *EdgeServer) fetchFromPeer(
	ctx context.Context,
	peer storage.PeerRecord,
	rule protocol.OriginRule,
	clientHeaders http.Header,
	method, host, pathAndQuery, enc, varySig, cacheKey string,
) (fetchedObject, string, error) {
	if e.p2pClient == nil {
		return fetchedObject{}, "", errors.New("p2p client not configured")
	}
	u := url.URL{
		Scheme: "https",
		Host:   peer.EdgeP2PAddr,
		Path:   "/_lambda/peer",
	}
	q := u.Query()
	q.Set("key", cacheKey)
	q.Set("method", method)
	q.Set("host", host)
	q.Set("path", pathAndQuery)
	q.Set("enc", enc)
	if varySig != "" {
		q.Set("vary", varySig)
	}
	u.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return fetchedObject{}, "", err
	}
	req.Header.Set(headerPeerFetch, e.cfg.ID)
	for _, hName := range rule.VaryHeaders {
		for _, part := range strings.Split(hName, ",") {
			part = http.CanonicalHeaderKey(strings.TrimSpace(part))
			if part == "" || part == "Accept-Encoding" {
				continue
			}
			for _, v := range clientHeaders.Values(part) {
				req.Header.Add(part, v)
			}
		}
	}

	resp, err := e.p2pClient.Do(req)
	if err != nil {
		return fetchedObject{}, "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fetchedObject{}, "", fmt.Errorf("peer %s returned status %d", peer.SlaveID, resp.StatusCode)
	}
	metaRaw, err := base64.StdEncoding.DecodeString(resp.Header.Get(headerPeerMeta))
	if err != nil {
		return fetchedObject{}, "", fmt.Errorf("decode peer meta: %w", err)
	}
	var meta peerTransferMeta
	if err := json.Unmarshal(metaRaw, &meta); err != nil {
		return fetchedObject{}, "", fmt.Errorf("unmarshal peer meta: %w", err)
	}

	peerStatus := resp.Header.Get(headerPeerStatus)
	if peerStatus == "" {
		peerStatus = "HIT"
	}

	entry := cache.Entry{
		Key:        cacheKey,
		Host:       meta.Host,
		Path:       meta.Path,
		Encoding:   meta.Encoding,
		StatusCode: meta.StatusCode,
		Headers:    meta.Headers,
		ETag:       meta.ETag,
		CreatedAt:  meta.CreatedAt,
		ExpiresAt:  meta.ExpiresAt,
		StaleUntil: meta.StaleUntil,
	}

	memThreshold := e.cache.MaxMemoryObjectBytes()
	if memThreshold <= 0 {
		memThreshold = 1 << 20
	}
	probeLimit := memThreshold + 1
	if e.cfg.MaxFetchBytes < probeLimit {
		probeLimit = e.cfg.MaxFetchBytes + 1
	}
	prefix, err := io.ReadAll(io.LimitReader(resp.Body, probeLimit))
	if err != nil {
		return fetchedObject{}, "", err
	}
	if int64(len(prefix)) <= memThreshold {
		if int64(len(prefix)) > e.cfg.MaxFetchBytes {
			return fetchedObject{}, "", cache.ErrObjectTooLarge
		}
		entry.Size = int64(len(prefix))
		return fetchedObject{entry: entry, body: prefix, cacheable: true}, peerStatus, nil
	}

	if !e.cache.HasDiskTier() {
		rest, err := io.ReadAll(io.LimitReader(resp.Body, e.cfg.MaxFetchBytes-int64(len(prefix))+1))
		if err != nil {
			return fetchedObject{}, "", err
		}
		full := append(prefix, rest...)
		if int64(len(full)) > e.cfg.MaxFetchBytes {
			return fetchedObject{}, "", cache.ErrObjectTooLarge
		}
		entry.Size = int64(len(full))
		return fetchedObject{entry: entry, body: full, cacheable: true}, peerStatus, nil
	}

	savedEntry, openFn, err := e.cache.PutStream(entry, io.MultiReader(bytes.NewReader(prefix), resp.Body), e.cfg.MaxFetchBytes, nil)
	if err != nil {
		return fetchedObject{}, "", err
	}
	return fetchedObject{entry: savedEntry, open: openFn, streamedDisk: true, cacheable: true}, peerStatus, nil
}

// handlePeerFetch serves internal mTLS P2P cache requests from peer edge nodes.
func (e *EdgeServer) handlePeerFetch(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
		http.Error(w, "mTLS client certificate required", http.StatusUnauthorized)
		return
	}
	q := r.URL.Query()
	cacheKey := q.Get("key")
	method := q.Get("method")
	host := strings.ToLower(strings.TrimSpace(q.Get("host")))
	pathAndQuery := q.Get("path")
	enc := q.Get("enc")
	varySig := q.Get("vary")
	if cacheKey == "" || host == "" || pathAndQuery == "" {
		http.Error(w, "missing key, host or path", http.StatusBadRequest)
		return
	}
	if method == "" {
		method = http.MethodGet
	}
	if enc == "" {
		enc = "identity"
	}

	if res, _, ok := e.lookupCache(method, host, pathAndQuery, enc, varySig); ok && !res.Expired {
		e.writePeerResponse(w, res.Entry, res.OpenReader, "HIT")
		return
	}

	// Consistent-hash Origin Shield fill: fetch from origin on behalf of cluster.
	rule, ok := e.lookupOrigin(host)
	if !ok {
		http.Error(w, "origin not configured", http.StatusNotFound)
		return
	}
	v, err, _ := e.cache.Do("shield:"+cacheKey, func() (any, error) {
		if res, _, hit := e.lookupCache(method, host, pathAndQuery, enc, varySig); hit && !res.Expired {
			return shieldResult{entry: res.Entry, open: res.OpenReader, peerStatus: "HIT", cacheable: true}, nil
		}
		fillCtx, fillCancel := context.WithTimeout(e.bgCtx, e.cfg.OriginTimeout)
		defer fillCancel()
		fetched, err := e.fetchFromOrigin(fillCtx, rule, method, host, pathAndQuery, enc, varySig, "", r.Header, nil, nil)
		if err != nil {
			return shieldResult{}, err
		}
		openFn := fetched.open
		if !fetched.streamedDisk {
			maxPut := rule.MaxObjectBytes
			if maxPut <= 0 {
				maxPut = e.cfg.MaxFetchBytes
			}
			if fetched.cacheable && (maxPut <= 0 || int64(len(fetched.body)) <= maxPut) {
				_ = e.cache.Put(fetched.entry, fetched.body)
			}
			bodyCopy := fetched.body
			openFn = func() (io.ReadSeekCloser, error) {
				return nopReadSeekCloser{bytes.NewReader(bodyCopy)}, nil
			}
		}
		return shieldResult{
			entry:      fetched.entry,
			open:       openFn,
			peerStatus: "SHIELD-MISS",
			cacheable:  fetched.cacheable,
		}, nil
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	sr := v.(shieldResult)
	if sr.cacheable {
		e.writePeerResponse(w, sr.entry, sr.open, sr.peerStatus)
		return
	}
	http.Error(w, "not cacheable", http.StatusNotFound)
}

type shieldResult struct {
	entry      cache.Entry
	open       func() (io.ReadSeekCloser, error)
	peerStatus string
	cacheable  bool
}

func (e *EdgeServer) writePeerResponse(w http.ResponseWriter, entry cache.Entry, open func() (io.ReadSeekCloser, error), peerStatus string) {
	rc, err := open()
	if err != nil {
		http.Error(w, "cache read error", http.StatusInternalServerError)
		return
	}
	defer rc.Close()

	meta := peerTransferMeta{
		Host:       entry.Host,
		Path:       entry.Path,
		Encoding:   entry.Encoding,
		StatusCode: entry.StatusCode,
		Headers:    entry.Headers,
		ETag:       entry.ETag,
		CreatedAt:  entry.CreatedAt,
		ExpiresAt:  entry.ExpiresAt,
		StaleUntil: entry.StaleUntil,
	}
	metaJSON, err := json.Marshal(meta)
	if err != nil {
		http.Error(w, "meta encode error", http.StatusInternalServerError)
		return
	}
	w.Header().Set(headerPeerMeta, base64.StdEncoding.EncodeToString(metaJSON))
	w.Header().Set(headerPeerStatus, peerStatus)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, rc)
}

type nopReadSeekCloser struct {
	*bytes.Reader
}

func (nopReadSeekCloser) Close() error { return nil }
