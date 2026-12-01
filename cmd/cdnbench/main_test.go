package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestSplitNonEmptyAndPercentile(t *testing.T) {
	got := splitNonEmpty(" https://edge1:8444 , , https://edge2:8445 ")
	if len(got) != 2 || got[0] != "https://edge1:8444" || got[1] != "https://edge2:8445" {
		t.Fatalf("unexpected splitNonEmpty output: %+v", got)
	}

	if p := percentile(nil, 0.95); p != 0 {
		t.Fatalf("expected 0 for empty percentile slice, got %v", p)
	}
	durs := []time.Duration{10 * time.Millisecond, 20 * time.Millisecond, 30 * time.Millisecond, 40 * time.Millisecond}
	if p := percentile(durs, 0.50); p != 20*time.Millisecond {
		t.Fatalf("expected p50=20ms, got %v", p)
	}
}

func TestOriginMuxAndFetchOriginHits(t *testing.T) {
	ts := httptest.NewServer(newOriginMux())
	defer ts.Close()

	for _, path := range []string{"/static/app.js", "/static/style.css", "/api/data.json", "/media/blob.bin", "/other"} {
		resp, err := http.Get(ts.URL + path)
		if err != nil {
			t.Fatalf("GET %s failed: %v", path, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s status=%d", path, resp.StatusCode)
		}
	}

	hits := fetchOriginHits(ts.URL + "/_origin/stats")
	if hits != 5 {
		t.Fatalf("expected 5 origin hits, got %d", hits)
	}
	if bad := fetchOriginHits(""); bad != -1 {
		t.Fatalf("expected -1 for empty statsURL, got %d", bad)
	}
}
