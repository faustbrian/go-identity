package identityhttp_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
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

// A controller flush commits the response, so a later panic aborts it
// instead of writing a rejection over the committed status.
func TestOperationPipelineControllerFlushWithoutFlusherCommits(t *testing.T) {
	c := simplePipeline()
	c.Handle = func(w http.ResponseWriter, _ *http.Request, _ int) {
		if err := http.NewResponseController(w).Flush(); err != nil {
			t.Fatal("controller flush failed", err)
		}
		panic("private diagnostic")
	}
	c.Reject = func(w http.ResponseWriter, _ *http.Request, _ error) {
		t.Error("committed response overwritten after a controller flush")
		w.WriteHeader(http.StatusServiceUnavailable)
	}
	h, err := identityhttp.NewOperationPipeline(c)
	if err != nil {
		t.Fatal(err)
	}
	func() {
		defer func() {
			if p := recover(); p != http.ErrAbortHandler {
				t.Errorf("committed panic answered %v, want http.ErrAbortHandler", p)
			}
		}()
		h.ServeHTTP(flushErrorOnlyWriter{httptest.NewRecorder()}, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://tenant.example/", nil))
	}()
}

// A controller flush passes through the router's header policy.
func TestRouterControllerFlushWithoutFlusherKeepsHeaderPolicy(t *testing.T) {
	op := routerOperation(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Cache-Control", "public")
		w.Header().Del("X-Content-Type-Options")
		w.Header().Set("Referrer-Policy", "unsafe-url")
		if err := http.NewResponseController(w).Flush(); err != nil {
			t.Fatal("controller flush failed", err)
		}
	}))
	h, _, err := identityhttp.NewRouter(routerPolicy(), []identityhttp.OperationDescriptor{op}, nil)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(flushErrorOnlyWriter{rec}, corsRequest("GET", op.Route.Path, ""))
	committed := rec.Result().Header
	if committed.Get("X-Content-Type-Options") != "nosniff" || committed.Get("Referrer-Policy") != "no-referrer" || committed.Get("Cache-Control") != "no-store" {
		t.Fatal("a controller flush bypassed the router header policy", committed)
	}
}
