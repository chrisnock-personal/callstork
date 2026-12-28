package main

import (
	"io"
	"net/http/httptest"
	"testing"
)

func TestMetricsHandlerServesOnlyMetrics(t *testing.T) {
	h := metricsHandler(func(w io.Writer) { _, _ = io.WriteString(w, "callstork_x 1\n") })
	for _, c := range []struct {
		method, path string
		code         int
	}{{"GET", "/metrics", 200}, {"GET", "/", 404}, {"GET", "/api/config", 404}, {"POST", "/metrics", 405}} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(c.method, c.path, nil))
		if w.Code != c.code {
			t.Errorf("%s %s = %d, want %d", c.method, c.path, w.Code, c.code)
		}
	}
}
