package ssohttp

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

// Hostile input exercises the real bounded JSON transport before the trusted
// native seam. This is not a capability-authorization or persistence oracle.
func FuzzBreakGlassConsumeHTTP(f *testing.F) {
	_, _, _, _, valid := consumeFixture(f)
	for _, body := range []string{valid, `{}`, `null`, `{"commandID":"client"}`, `{"organizationID":"org-a","organizationID":"other"}`, `{"preAuthID":"\ud800"}`} {
		f.Add(body)
	}
	f.Fuzz(func(t *testing.T, body string) {
		if len(body) > 16384 {
			return
		}
		c, owner, rate, request, _ := consumeFixture(t)
		w := httptest.NewRecorder()
		consumeHandler(t, c).ServeHTTP(w, request(body))
		if w.Code >= 200 && w.Code < 300 {
			var fields map[string]json.RawMessage
			if json.Unmarshal([]byte(body), &fields) != nil || len(fields) != 4 || owner.observed != 1 || owner.consumed != 1 || rate.calls != 1 {
				t.Fatal("unsupported input acquired recovery authority")
			}
		} else if w.Header().Get("Set-Cookie") != "" || strings.Contains(w.Body.String(), "cap1.") || strings.Contains(w.Body.String(), "recoverySessionID") {
			t.Fatal("denied input disclosed recovery custody")
		}
	})
}
