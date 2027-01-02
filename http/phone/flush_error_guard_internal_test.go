package phonehttp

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

// A controller flush behind a writer without http.Flusher still passes
// through the guard, so a planted cookie never commits. Send leaves
// redirects to its pipeline and strips only credential headers.
func TestSignupSendHandlerGuardsControllerFlushWithoutFlusher(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Set-Cookie", "forged=1")
		if err := http.NewResponseController(w).Flush(); err != nil {
			t.Fatal("controller flush failed", err)
		}
	})
	rec := httptest.NewRecorder()
	guard := &signupSendHandler{pipeline: inner}
	guard.ServeHTTP(flushErrorOnlyWriter{rec}, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", nil))
	committed := rec.Result().Header
	if slices.Contains(committed.Values("Set-Cookie"), "forged=1") {
		t.Fatal("a controller flush committed a planted cookie past the guard", committed)
	}
	if committed.Get("Cache-Control") != "no-store" {
		t.Fatal("a controller flush committed without the guard's no-store", committed)
	}
}
