package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// countingWriter counts a sign-in while the metrics are being written
type countingWriter struct {
	http.ResponseWriter
	m *metrics
}

func (w countingWriter) Write(b []byte) (int, error) {
	w.m.inc("bridge_callbacks_total", "outcome", "code")
	return w.ResponseWriter.Write(b)
}

func TestScrapeDoesNotBlockSignIns(t *testing.T) {
	m := newMetrics()

	// This deadlocks if the lock is held while writing
	m.ServeHTTP(countingWriter{httptest.NewRecorder(), m}, httptest.NewRequest(http.MethodGet, "/metrics", nil))
}
