package oauthhttp_test

import (
	"net/http"
	"net/http/httptest"

	"github.com/faustbrian/go-identity/http/deliverytest"
)

// earlyWriteCase selects how the hostile early write commits and, with
// flushErrorOnly, serves through a writer that has FlushError but no
// http.Flusher, as a server's writer may. httpsnoop routes FlushError
// through a Flush hook only when the writer also has Flush, so behind that
// writer a guard sees a controller flush only in its FlushError hook.
type earlyWriteCase struct {
	write          deliverytest.Write
	flushErrorOnly bool
}

var earlyWriteCases = []earlyWriteCase{{deliverytest.Flush, false}, {deliverytest.Stream, false}, {deliverytest.FlushError, false}, {deliverytest.FlushError, true}}

func (tc earlyWriteCase) writer(w deliverytest.Recorder) http.ResponseWriter {
	if tc.flushErrorOnly {
		return flushErrorOnlyWriter{w.ResponseRecorder}
	}
	return w
}

type flushErrorOnlyWriter struct{ rec *httptest.ResponseRecorder }

func (w flushErrorOnlyWriter) Header() http.Header         { return w.rec.Header() }
func (w flushErrorOnlyWriter) Write(b []byte) (int, error) { return w.rec.Write(b) }
func (w flushErrorOnlyWriter) WriteHeader(code int)        { w.rec.WriteHeader(code) }
func (w flushErrorOnlyWriter) FlushError() error           { w.rec.Flush(); return nil }
