package proxy

import (
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"github.com/andybalholm/brotli"
)

const (
	minCompressBytes   = 256
	maxCompressBytes   = 16 << 20
	maxDecompressBytes = 16 << 20
)

var (
	errDecompressedTooLarge = errors.New("decompressed origin body exceeds safety limit")

	brotliWriterPool = sync.Pool{
		New: func() any {
			return brotli.NewWriterLevel(io.Discard, brotli.DefaultCompression)
		},
	}
	gzipWriterPool = sync.Pool{
		New: func() any {
			return gzip.NewWriter(io.Discard)
		},
	}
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
		w := brotliWriterPool.Get().(*brotli.Writer)
		w.Reset(&buf)
		_, writeErr := w.Write(raw)
		closeErr := w.Close()
		w.Reset(io.Discard)
		brotliWriterPool.Put(w)
		if writeErr != nil || closeErr != nil {
			return raw, "identity", false
		}
		return buf.Bytes(), "br", true
	case "gzip":
		var buf bytes.Buffer
		w := gzipWriterPool.Get().(*gzip.Writer)
		w.Reset(&buf)
		_, writeErr := w.Write(raw)
		closeErr := w.Close()
		w.Reset(io.Discard)
		gzipWriterPool.Put(w)
		if writeErr != nil || closeErr != nil {
			return raw, "identity", false
		}
		return buf.Bytes(), "gzip", true
	default:
		return raw, "identity", false
	}
}

func decompressIfNeeded(originEncoding string, body []byte, maxBytes int64) ([]byte, string, error) {
	enc := strings.ToLower(strings.TrimSpace(originEncoding))
	if enc == "" || enc == "identity" {
		return body, "identity", nil
	}
	if maxBytes <= 0 {
		maxBytes = maxDecompressBytes
	}
	switch enc {
	case "gzip":
		r, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			return body, enc, nil
		}
		defer r.Close()
		out, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
		if err != nil {
			return body, enc, nil
		}
		if int64(len(out)) > maxBytes {
			return nil, enc, errDecompressedTooLarge
		}
		return out, "identity", nil
	case "br":
		out, err := io.ReadAll(io.LimitReader(brotli.NewReader(bytes.NewReader(body)), maxBytes+1))
		if err != nil {
			return body, enc, nil
		}
		if int64(len(out)) > maxBytes {
			return nil, enc, errDecompressedTooLarge
		}
		return out, "identity", nil
	default:
		// Preserve unknown Content-Encoding (e.g. zstd/deflate) instead of corrupting it.
		return body, enc, nil
	}
}
