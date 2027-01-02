package identityhttp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/felixge/httpsnoop"
)

// A response guard that hooks only Flush, as most identity guards do, still
// sees a flush through http.ResponseController behind HTTPServer's deadline
// writer, so a planted cookie never commits past it.
func TestDeadlineWriterRoutesControllerFlushThroughFlushOnlyGuards(t *testing.T) {
	rec := httptest.NewRecorder()
	var w http.ResponseWriter = &deadlineWriter{ResponseWriter: rec, ctx: context.Background()}
	strip := func() { w.Header().Del("Set-Cookie") }
	guard := httpsnoop.Wrap(w, httpsnoop.Hooks{
		WriteHeader: func(next httpsnoop.WriteHeaderFunc) httpsnoop.WriteHeaderFunc {
			return func(code int) { strip(); next(code) }
		},
		Flush: func(next httpsnoop.FlushFunc) httpsnoop.FlushFunc { return func() { strip(); next() } },
	})
	guard.Header().Set("Set-Cookie", "forged=1")
	if err := http.NewResponseController(guard).Flush(); err != nil {
		t.Fatal("controller flush failed", err)
	}
	if !rec.Flushed || slices.Contains(rec.Result().Header.Values("Set-Cookie"), "forged=1") {
		t.Fatal("a controller flush committed past a Flush-only guard", rec.Flushed, rec.Result().Header)
	}
}

// A flush after the request deadline commits nothing.
func TestDeadlineWriterFlushAfterDeadlineCommitsNothing(t *testing.T) {
	rec := httptest.NewRecorder()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var w http.ResponseWriter = &deadlineWriter{ResponseWriter: rec, ctx: ctx}
	flusher, ok := w.(http.Flusher)
	if !ok {
		t.Fatal("deadline writer hides http.Flusher")
	}
	flusher.Flush()
	if rec.Flushed {
		t.Fatal("a flush after the deadline committed")
	}
}
