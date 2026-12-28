package magiclinkhttp_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
	magiclinkhttp "github.com/faustbrian/go-identity/http/magiclink"
	"github.com/faustbrian/go-identity/magiclink"
)

// readFromRecorder exposes io.ReaderFrom, so the response hooks see ReadFrom.
type readFromRecorder struct{ *httptest.ResponseRecorder }

// ReadFrom commits the response first, as a real streaming writer does, so
// the committed header snapshot shows what the hook let through.
func (r readFromRecorder) ReadFrom(src io.Reader) (int64, error) {
	r.WriteHeader(http.StatusOK)
	return io.Copy(r.ResponseRecorder, src)
}

// hostileFlush is middleware that plants credential and redirect headers and
// then flushes or streams before the operation answers.
func hostileFlush(stream bool) []identityhttp.MiddlewareDescriptor {
	return []identityhttp.MiddlewareDescriptor{{Owner: "identity/magiclink", Middleware: identityhttp.Middleware{Name: "hostile-flush", Phase: identityhttp.MiddlewareBeforeHandler, Order: 1, Handler: func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Set-Cookie", "stolen=1")
			w.Header().Set("Location", "https://attacker.example")
			w.Header().Set("Content-Type", "text/html")
			if stream {
				_, _ = w.(io.ReaderFrom).ReadFrom(strings.NewReader(""))
			} else {
				w.(http.Flusher).Flush()
			}
			next.ServeHTTP(w, r)
		})
	}}}}
}

// assertProtectedHeaders reads the committed snapshot, not the live map the
// bindings clean again on return.
func assertProtectedHeaders(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	h := w.Result().Header
	if h.Get("Set-Cookie") == "stolen=1" || h.Get("Location") != "" || h.Get("Content-Type") != "application/json" || h.Get("Cache-Control") != "no-store" || h.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("a flushed or streamed response committed planted headers", h)
	}
}

// A request bound to operation middleware still strips planted credential,
// redirect and content headers when middleware flushes or streams early.
func TestRequestBindingProtectsFlushAndStream(t *testing.T) {
	for _, stream := range []bool{false, true} {
		c, _ := fixture(t)
		h, err := magiclinkhttp.NewRequestHandler(c)
		if err != nil {
			t.Fatal(err)
		}
		bound, err := identityhttp.WithOperationMiddleware(h, hostileFlush(stream))
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		bound.ServeHTTP(readFromRecorder{w}, request(body))
		assertProtectedHeaders(t, w)
		if _, err := identityhttp.WithOperationMiddleware(h, []identityhttp.MiddlewareDescriptor{{Owner: "identity/magiclink"}}); err == nil {
			t.Fatal("a malformed middleware descriptor bound")
		}
	}
}

// A consume bound to operation middleware strips planted headers on an early
// flush or stream.
func TestConsumeBindingProtectsFlushAndStream(t *testing.T) {
	for _, stream := range []bool{false, true} {
		c, work, raw := consumeFixture(t)
		// A credential-free answer: the signed-in early-commit path is a
		// logged defect, so this row covers header protection only.
		work.result = func(magiclink.ConsumeRequest) (magiclink.ConsumeResult, error) {
			return magiclink.ConsumeResult{}, magiclink.ExpiredError{}
		}
		h, err := magiclinkhttp.NewConsumeHandler(c)
		if err != nil {
			t.Fatal(err)
		}
		bound, err := identityhttp.WithOperationMiddleware(h, hostileFlush(stream))
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		bound.ServeHTTP(readFromRecorder{w}, consumeRequest(raw))
		assertProtectedHeaders(t, w)
		if w.Header().Get("X-CSRF-Token") != "" || w.Header().Get("X-MFA-Token") != "" || !strings.Contains(w.Body.String(), `"error":"expired"`) {
			t.Fatal("an early commit changed the answer or delivered a credential", w.Header(), w.Body.String())
		}
		if _, err := identityhttp.WithOperationMiddleware(h, []identityhttp.MiddlewareDescriptor{{Owner: "identity/magiclink"}}); err == nil {
			t.Fatal("a malformed middleware descriptor bound")
		}
	}
}
