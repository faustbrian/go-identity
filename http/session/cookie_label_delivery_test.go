package sessionhttp

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestCookieLabelWriterRechecksTheExclusiveProofDeadlineAtCommit(t *testing.T) {
	for _, expired := range []bool{false, true} {
		cutoff := time.Date(2026, 12, 3, 5, 0, 0, 0, time.UTC)
		now := cutoff.Add(-time.Nanosecond)
		delivery := &readDelivery{protectSynchronizer: true, sessionVersion: "2", synchronizer: "owned-replacement-proof",
			valid: func() bool { return now.Before(cutoff) }}
		h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header()["x-csrf-token"] = []string{"unowned-proof"}
			w.Header().Add("Set-Cookie", "unowned-cookie=1")
			if expired {
				now = cutoff
			}
			response(w, 200, `{"device":{"label":"personal metadata"}}`)
		})
		w := httptest.NewRecorder()
		serveSessionCookiesChecked(h, w, httptest.NewRequest(http.MethodPost, cookieLabelUpdatePath, nil), func() []string { return nil }, delivery)
		if w.Header().Get("Set-Cookie") != "" || len(w.Header()["x-csrf-token"]) != 0 {
			t.Fatal("an unowned response cookie or proof survived writer custody")
		}
		if !expired && (w.Code != 200 || w.Header().Get("X-CSRF-Token") != "owned-replacement-proof" || w.Header().Get(sessionVersionHeader) != "2") {
			t.Fatal("a live original cutoff withheld the owned fresh success")
		}
		if expired && (w.Code != 503 || w.Header().Get("X-CSRF-Token") != "" || w.Header().Get(sessionVersionHeader) != "" || strings.Contains(w.Body.String(), "personal metadata")) {
			t.Fatal("the exclusive original cutoff allowed protected response data")
		}
	}
}
