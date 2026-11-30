package metrics

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestExporterServeHTTP(t *testing.T) {
	exp := NewExporter(nil)
	exp.HeartbeatsTotal.Add(42)
	exp.TasksDispatched.Add(7)

	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rec := httptest.NewRecorder()
	exp.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{
		"lambda_heartbeats_total 42",
		"lambda_tasks_dispatched_total 7",
		"lambda_goroutines ",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing metric %q in body:\n%s", want, body)
		}
	}
}
