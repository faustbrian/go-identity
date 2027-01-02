package passkeyhttp

import (
	"crypto/rand"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

// failingEntropy is a crypto/rand source that cannot be read.
type failingEntropy struct{}

func (failingEntropy) Read([]byte) (int, error) { return 0, errors.New("synthetic entropy outage") }

// withFailingEntropy replaces crypto/rand.Reader for the duration of serve.
// The caller must not run in parallel: rand.Reader is process-wide.
func withFailingEntropy(t *testing.T, serve func()) {
	t.Helper()
	original := rand.Reader
	rand.Reader = failingEntropy{}
	defer func() { rand.Reader = original }()
	serve()
}

// When a correlation or attempt ID cannot be drawn, every session-
// authenticated handler refuses as unavailable before any native call.
// Not parallel: it replaces the process-wide crypto/rand.Reader.
func TestHandlersRefuseWhenCommandIDsCannotBeDrawn(t *testing.T) {
	for name, build := range map[string]func(t *testing.T) (http.Handler, *http.Request, func() int){
		"registration": func(t *testing.T) (http.Handler, *http.Request, func() int) {
			c, owner, _, cookie, device, csrf := scriptedRegistrationFixture(t)
			h, err := NewRegistrationOptionsHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			return h, registrationRequest("register-options", registrationOptionsWire, cookie, device, csrf), func() int { return owner.deniedEnrollment.options }
		},
		"update": func(t *testing.T) (http.Handler, *http.Request, func() int) {
			c, owner, _, _, cookie, csrf := updateFixture(t)
			h, err := NewUpdateHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			return h, updateRequest(updateWire, cookie, csrf), func() int { return owner.calls }
		},
		"delete": func(t *testing.T) (http.Handler, *http.Request, func() int) {
			c, owner, _, cookie, csrf := deletionFixture(t)
			h, err := NewDeleteHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			return h, deletionRequest(deleteWire, cookie, csrf), func() int { return owner.calls }
		},
		"session update": func(t *testing.T) (http.Handler, *http.Request, func() int) {
			c, owner, _, _, cookie, csrf := sessionUpdateFixture(t)
			h, err := NewSessionUpdateHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			return h, updateRequest(sessionUpdateOptionsWire, cookie, csrf), func() int { return owner.options + owner.completions }
		},
		"session deletion": func(t *testing.T) (http.Handler, *http.Request, func() int) {
			c, owner, _, _, cookie, csrf := sessionDeletionFixture(t)
			h, err := NewSessionDeletionHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			return h, deletionRequest(sessionDeletionOptionsWire, cookie, csrf), func() int { return owner.options }
		},
		"session enrollment": func(t *testing.T) (http.Handler, *http.Request, func() int) {
			c, owner, _, cookie, csrf := sessionEnrollmentFixture(t)
			h, err := NewSessionEnrollmentOptionsHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			return h, enrollmentRequest("register-options", enrollmentAssertionWire, cookie, csrf), func() int { return owner.assertions }
		},
		"inventory": func(t *testing.T) (http.Handler, *http.Request, func() int) {
			c, owner, _, cookie := inventoryFixture(t)
			h, err := NewListHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			return h, listRequest(cookie, ""), func() int { return owner.calls }
		},
	} {
		t.Run(name, func(t *testing.T) {
			h, r, calls := build(t)
			w := httptest.NewRecorder()
			withFailingEntropy(t, func() { h.ServeHTTP(w, r) })
			if w.Code != http.StatusServiceUnavailable || calls() != 0 {
				t.Fatal("a handler proceeded without a command ID", w.Code, calls(), w.Body.String())
			}
		})
	}
}
