package sessionhttp

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
)

// flushErrorOnlyWriter exposes FlushError without http.Flusher, as a
// server's writer may (HTTPServer's did before 60a52340b). httpsnoop routes
// FlushError through a Flush hook only when the writer also has Flush, so
// behind this writer a guard sees a controller flush only in its FlushError
// hook.
type flushErrorOnlyWriter struct{ rec *httptest.ResponseRecorder }

func (w flushErrorOnlyWriter) Header() http.Header         { return w.rec.Header() }
func (w flushErrorOnlyWriter) Write(b []byte) (int, error) { return w.rec.Write(b) }
func (w flushErrorOnlyWriter) WriteHeader(code int)        { w.rec.WriteHeader(code) }
func (w flushErrorOnlyWriter) FlushError() error           { w.rec.Flush(); return nil }

func plantedControllerFlush(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Set-Cookie", "forged=1")
		w.Header().Set("Location", "https://forged.invalid")
		if err := http.NewResponseController(w).Flush(); err != nil {
			t.Fatal("controller flush failed", err)
		}
	})
}

// A controller flush behind a writer without http.Flusher still passes
// through each session response guard: planted headers never commit, and a
// read whose custody lapsed commits 503, not an implicit 200.
func TestSessionGuardsControllerFlushWithoutFlusher(t *testing.T) {
	for name, serve := range map[string]func(http.ResponseWriter, *http.Request){
		"session cookies": func(w http.ResponseWriter, r *http.Request) {
			serveSessionCookies(plantedControllerFlush(t), w, r, func() []string { return nil })
		},
		"bearer issue": func(w http.ResponseWriter, r *http.Request) {
			serveBearerIssueResponse(plantedControllerFlush(t), w, r)
		},
	} {
		rec := httptest.NewRecorder()
		serve(flushErrorOnlyWriter{rec}, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", nil))
		committed := rec.Result().Header
		if slices.Contains(committed.Values("Set-Cookie"), "forged=1") || committed.Get("Location") != "" || committed.Get("Cache-Control") != "no-store" {
			t.Fatal(name, "a controller flush committed past the guard", committed)
		}
	}
	rec := httptest.NewRecorder()
	delivery := &readDelivery{valid: func() bool { return false }}
	serveSessionCookiesChecked(plantedControllerFlush(t), flushErrorOnlyWriter{rec}, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil), func() []string { return nil }, delivery)
	if rec.Code != http.StatusServiceUnavailable || !delivery.committed || !delivery.refused {
		t.Fatal("a controller flush committed a lapsed read as", rec.Code, delivery.committed, delivery.refused)
	}
}
