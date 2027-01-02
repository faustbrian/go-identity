package identityhttp

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

type corsFlushErrorOnlyWriter struct{ rec *httptest.ResponseRecorder }

func (w corsFlushErrorOnlyWriter) Header() http.Header         { return w.rec.Header() }
func (w corsFlushErrorOnlyWriter) Write(b []byte) (int, error) { return w.rec.Write(b) }
func (w corsFlushErrorOnlyWriter) WriteHeader(code int)        { w.rec.WriteHeader(code) }
func (w corsFlushErrorOnlyWriter) FlushError() error           { w.rec.Flush(); return nil }

// A controller flush behind a writer with FlushError but no http.Flusher
// reapplies the CORS policy before it commits.
func TestCORSCustodyControllerFlushWithoutFlusherKeepsPolicy(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=60")
		w.Header().Del("Vary")
		if err := http.NewResponseController(w).Flush(); err != nil {
			t.Fatal("controller flush failed", err)
		}
	})
	rec := httptest.NewRecorder()
	serveCORSCustody(inner, corsFlushErrorOnlyWriter{rec}, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil), nil, []string{"Origin"}, true)
	committed := rec.Result().Header
	if committed.Get("Cache-Control") != "no-store" || committed.Get("Vary") == "" {
		t.Fatal("a controller flush bypassed the CORS policy", committed)
	}
}
