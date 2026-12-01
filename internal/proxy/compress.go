package proxy

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/andybalholm/brotli"
)

const (
	minCompressBytes = 256
	maxCompressBytes = 16 << 20
)

// NegotiateEncoding picks the preferred response content-encoding ("br", "gzip",
// or "identity") from the request Accept-Encoding header. Range requests always
// use identity so byte-range slicing remains valid.
func NegotiateEncoding(r *http.Request) string {
	if r.Header.Get("Range") != "" {
		return "identity"
	}
	ae := r.Header.Get("Accept-Encoding")
	if ae == "" {
		return "identity"
	}
	var hasBr, hasGzip bool
	for _, token := range strings.Split(ae, ",") {
		part := strings.TrimSpace(strings.ToLower(token))
		if part == "" {
			continue
		}
		name, params, _ := strings.Cut(part, ";")
		name = strings.TrimSpace(name)
		if qZero(params) {
			continue
		}
		switch name {
		case "br":
			hasBr = true
		case "gzip":
			hasGzip = true
		}
	}
	if hasBr {
		return "br"
	}
	if hasGzip {
		return "gzip"
	}
	return "identity"
}

func qZero(params string) bool {
	if params == "" {
		return false
	}
	for _, p := range strings.Split(params, ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(p), "=")
		if ok && strings.TrimSpace(k) == "q" {
			f, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
			if err == nil && f == 0 {
				return true
			}
		}
	}
	return false
}

func isCompressibleContentType(ct string) bool {
	ct = strings.ToLower(strings.TrimSpace(ct))
	if idx := strings.IndexByte(ct, ';'); idx >= 0 {
		ct = strings.TrimSpace(ct[:idx])
	}
	if strings.HasPrefix(ct, "text/") {
		return true
	}
	switch ct {
	case "application/json",
		"application/javascript",
		"application/x-javascript",
		"application/xml",
		"application/xhtml+xml",
		"image/svg+xml",
		"application/wasm":
		return true
	default:
		return false
	}
}

func compressBody(encoding string, contentType string, raw []byte) ([]byte, string, bool) {
	if encoding == "identity" || len(raw) < minCompressBytes || len(raw) > maxCompressBytes {
		return raw, "identity", false
	}
	if !isCompressibleContentType(contentType) {
		return raw, "identity", false
	}
	switch encoding {
	case "br":
		var buf bytes.Buffer
		w := brotli.NewWriterLevel(&buf, brotli.DefaultCompression)
		if _, err := w.Write(raw); err != nil {
			_ = w.Close()
			return raw, "identity", false
		}
		if err := w.Close(); err != nil {
			return raw, "identity", false
		}
		return buf.Bytes(), "br", true
	case "gzip":
		var buf bytes.Buffer
		w := gzip.NewWriter(&buf)
		if _, err := w.Write(raw); err != nil {
			_ = w.Close()
			return raw, "identity", false
		}
		if err := w.Close(); err != nil {
			return raw, "identity", false
		}
		return buf.Bytes(), "gzip", true
	default:
		return raw, "identity", false
	}
}

func decompressIfNeeded(originEncoding string, body []byte) ([]byte, string) {
	switch strings.ToLower(strings.TrimSpace(originEncoding)) {
	case "gzip":
		r, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			return body, originEncoding
		}
		defer r.Close()
		out, err := io.ReadAll(r)
		if err != nil {
			return body, originEncoding
		}
		return out, "identity"
	case "br":
		out, err := io.ReadAll(brotli.NewReader(bytes.NewReader(body)))
		if err != nil {
			return body, originEncoding
		}
		return out, "identity"
	default:
		return body, "identity"
	}
}
