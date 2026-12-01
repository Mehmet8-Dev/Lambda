package routing

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
)

// HTTPHandler returns an L7 HTTP router supporting "redirect" (307) and "proxy" modes.
func (r *Router) HTTPHandler(mode string) http.Handler {
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode == "" {
		mode = "redirect"
	}
	scheme := "http"
	if r.edgeTLS {
		scheme = "https"
	}

	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/_lambda/health" {
			healthy := 0
			for _, t := range r.ListTargets() {
				if t.Healthy && t.HTTPAddr != "" {
					healthy++
				}
			}
			w.Header().Set("Content-Type", "application/json")
			if healthy == 0 {
				w.WriteHeader(http.StatusServiceUnavailable)
				_ = json.NewEncoder(w).Encode(map[string]any{"status": "degraded", "healthy_edges": 0})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "healthy_edges": healthy})
			return
		}
		if req.URL.Path == "/_lambda/routing" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"targets": r.ListTargets()})
			return
		}
		region := req.Header.Get("X-Client-Region")
		if region == "" {
			region = req.URL.Query().Get("region")
		}
		if region == "" {
			if host, _, err := net.SplitHostPort(req.RemoteAddr); err == nil {
				region = r.RegionForIP(host)
			}
		}

		target, ok := r.SelectEdge(region)
		if !ok {
			http.Error(w, "no healthy edge nodes available", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("X-Routed-Edge", target.ID)
		w.Header().Set("X-Routed-Region", target.Region)

		if mode == "proxy" {
			p := r.getProxy(scheme, target.HTTPAddr)
			if p == nil {
				http.Error(w, "invalid edge target address", http.StatusBadGateway)
				return
			}
			p.ServeHTTP(w, req)
			return
		}

		safePath := req.URL.EscapedPath()
		if safePath == "" {
			safePath = "/"
		} else if !strings.HasPrefix(safePath, "/") {
			safePath = "/" + safePath
		}
		dest := scheme + "://" + target.HTTPAddr + safePath
		if req.URL.RawQuery != "" {
			dest += "?" + req.URL.RawQuery
		}
		http.Redirect(w, req, dest, http.StatusTemporaryRedirect)
	})
}

func (r *Router) getProxy(scheme, addr string) *httputil.ReverseProxy {
	key := scheme + "://" + addr
	r.proxiesMu.Lock()
	defer r.proxiesMu.Unlock()
	if p, ok := r.proxies[key]; ok {
		return p
	}
	u, err := url.Parse(key)
	if err != nil || u.Host == "" {
		return nil
	}
	p := httputil.NewSingleHostReverseProxy(u)
	p.Transport = r.edgeClient.Transport
	origDirector := p.Director
	p.Director = func(req *http.Request) {
		origHost := req.Host
		origProto := "http"
		if req.TLS != nil {
			origProto = "https"
		}
		origDirector(req)
		// Preserve client Host header so multi-origin lookup on Edge succeeds.
		req.Host = origHost
		if req.Header.Get("X-Forwarded-Proto") == "" {
			req.Header.Set("X-Forwarded-Proto", origProto)
		}
	}
	p.ErrorHandler = func(w http.ResponseWriter, _ *http.Request, err error) {
		if errors.Is(err, context.Canceled) {
			return
		}
		http.Error(w, "edge proxy error: "+err.Error(), http.StatusBadGateway)
	}
	r.proxies[key] = p
	return p
}
