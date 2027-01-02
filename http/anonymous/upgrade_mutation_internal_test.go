package anonymoushttp

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// hintRecorder keeps net/http semantics for 1xx statuses: they are sent
// ahead and never become the final status.
type hintRecorder struct {
	*httptest.ResponseRecorder
	hints []int
	// hinted holds the headers each informational response would carry.
	hinted []http.Header
}

func (w *hintRecorder) WriteHeader(status int) {
	if status < 200 {
		w.hints = append(w.hints, status)
		w.hinted = append(w.hinted, w.Header().Clone())
		return
	}
	w.ResponseRecorder.WriteHeader(status)
}

// serveArmed runs a handler that arms a live fresh result and then writes
// statuses through the browser custody pipeline.
func serveArmed(t *testing.T, statuses ...int) *hintRecorder {
	t.Helper()
	p := &browserPipeline{pipeline: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a := attemptFor(r)
		if a == nil {
			t.Error("the browser pipeline installed no attempt")
			return
		}
		a.ctx, a.cookies, a.csrf, a.fresh = r.Context(), []string{"session=1"}, "synchronizer", func() bool { return true }
		for _, status := range statuses {
			w.WriteHeader(status)
		}
		_, _ = w.Write([]byte("{}\n"))
	})}
	w := &hintRecorder{ResponseRecorder: httptest.NewRecorder()}
	p.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", nil))
	return w
}

func TestBrowserCustodyTreatsContinueAsInformational(t *testing.T) {
	w := serveArmed(t, http.StatusContinue, http.StatusOK)
	if len(w.hinted) != 1 || w.hinted[0].Get("Set-Cookie") != "" || w.hinted[0].Get("X-CSRF-Token") != "" {
		t.Fatal("a 100 Continue carried a credential", w.hinted)
	}
	if len(w.hints) != 1 || w.hints[0] != http.StatusContinue || w.Code != http.StatusOK || w.Header().Get("Set-Cookie") != "session=1" || w.Header().Get("X-CSRF-Token") != "synchronizer" {
		t.Fatal("a 100 Continue withdrew or revealed the live result", w.hints, w.Code, w.Header())
	}
}

func TestBrowserCustodyWithdrawsALiveResultFromAFailure(t *testing.T) {
	w := serveArmed(t, http.StatusConflict)
	if w.Code != http.StatusConflict || w.Header().Get("Set-Cookie") != "" || w.Header().Get("X-CSRF-Token") != "" {
		t.Fatal("a failure status delivered a live result", w.Code, w.Header())
	}
}
