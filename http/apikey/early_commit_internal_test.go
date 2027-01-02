package apikeyhttp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/http/deliverytest"
)

// Middleware that commits early through any path never strands a created
// key: the issued secret travels in the body, which every later write still
// carries, so a committed create is either delivered with its secret or not
// claimed at all, and no planted redirect survives.
func TestCreateEarlyCommitNeverClaimsAnUndeliveredKey(t *testing.T) {
	for _, tc := range []struct {
		write deliverytest.Write
		// flushErrorOnly serves through a writer that has FlushError but no
		// http.Flusher, as a server's writer may.
		flushErrorOnly bool
	}{{deliverytest.Flush, false}, {deliverytest.Stream, false}, {deliverytest.FlushError, false}, {deliverytest.FlushError, true}} {
		write := tc.write
		f := newFixture(t)
		generated, err := apikey.GenerateSecret()
		if err != nil {
			t.Fatal(err)
		}
		wire, err := generated.Reveal()
		if err != nil {
			t.Fatal(err)
		}
		issued, err := apikey.ParseSecret(wire)
		if err != nil {
			t.Fatal(err)
		}
		result, _ := wireFixtureResultWithSecret(t, f, "create", identity.CommitOutcomeCommitted, false, issued)
		f.native.issued = &result
		feature, err := NewFeature(f.config)
		if err != nil {
			t.Fatal(err)
		}
		var create identityhttp.OperationDescriptor
		for _, operation := range feature.Operations() {
			if operation.Record.OperationID == "identity.apikey.create" {
				create = operation
			}
		}
		if create.Handler == nil {
			t.Fatal("create operation not selected")
		}
		h, err := identityhttp.WithOperationMiddleware(create.Handler, deliverytest.EarlyWrite("identity/apikey", write))
		if err != nil {
			t.Fatal(err)
		}
		w := deliverytest.NewRecorder()
		var target http.ResponseWriter = w
		if tc.flushErrorOnly {
			target = flushErrorOnlyWriter{w.ResponseRecorder}
		}
		h.ServeHTTP(target, f.request("create", `{"name":"consumer key","permissions":["read"],"expiresAt":"2026-10-29T12:00:00Z"}`))
		var out commandResponse
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(write, "undecodable create response", err, w.Body.String())
		}
		if out.Committed && out.Secret == "" {
			t.Fatal(write, "a committed create was claimed without its secret", w.Body.String())
		}
		// The body carries the credential, so an early commit still delivers it.
		if f.native.calls != 1 || w.Code != http.StatusOK || !out.Committed || out.Secret != wire {
			t.Fatal(write, "the created key was not delivered in full", f.native.calls, w.Code, w.Body.String())
		}
		// The early write's planted cookie and content type never survive.
		for _, cookie := range w.Result().Header.Values("Set-Cookie") {
			if strings.Contains(cookie, "forged=1") {
				t.Fatal(write, "a planted cookie survived the commit", cookie)
			}
		}
		if got := w.Result().Header.Get("Content-Type"); got != "application/json" {
			t.Fatal(write, "the planted content type survived the commit", got)
		}
		if err := deliverytest.Redirected(w.ResponseRecorder); err != nil {
			t.Fatal(write, err)
		}
	}
}

// flushErrorOnlyWriter exposes FlushError without http.Flusher, as a
// server's writer may (HTTPServer's did before 60a52340b). httpsnoop routes
// FlushError through a Flush hook only when the writer also has Flush, so
// behind this writer a guard sees a controller flush only in a FlushError
// hook.
type flushErrorOnlyWriter struct{ rec *httptest.ResponseRecorder }

func (w flushErrorOnlyWriter) Header() http.Header         { return w.rec.Header() }
func (w flushErrorOnlyWriter) Write(b []byte) (int, error) { return w.rec.Write(b) }
func (w flushErrorOnlyWriter) WriteHeader(code int)        { w.rec.WriteHeader(code) }
func (w flushErrorOnlyWriter) FlushError() error           { w.rec.Flush(); return nil }
