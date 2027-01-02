package passkeyhttp

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/session"
)

// failingObserver is a session store that cannot be read.
type failingObserver struct{}

func (failingObserver) ObserveSession(context.Context, session.SessionLookup) (session.SessionObservation, error) {
	return session.SessionObservation{}, errors.New("synthetic session store outage")
}

// unreadableSessions is a real session service over a store that cannot be
// read, keyed like the fixtures' services.
func unreadableSessions(t *testing.T, now func() time.Time) *session.SessionService {
	t.Helper()
	lookup, err := session.NewDigestKey(1, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := session.NewSessionService(failingObserver{}, session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: "identity", Clock: transportClock{now}, MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{lookup}})
	if err != nil {
		t.Fatal(err)
	}
	return sessions
}

// A failed session read is unavailable, never unauthenticated and never a
// native call, for every session-authenticated handler.
func TestFailedSessionReadsStopEverySessionHandler(t *testing.T) {
	for name, build := range map[string]func(t *testing.T) (http.Handler, *http.Request, func() int){
		"registration": func(t *testing.T) (http.Handler, *http.Request, func() int) {
			c, owner, _, cookie, device, csrf := scriptedRegistrationFixture(t)
			c.Sessions = unreadableSessions(t, c.Now)
			h, err := NewRegistrationOptionsHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			return h, registrationRequest("register-options", registrationOptionsWire, cookie, device, csrf), func() int { return owner.proofReads + owner.deniedEnrollment.options }
		},
		"update": func(t *testing.T) (http.Handler, *http.Request, func() int) {
			c, owner, proofs, _, cookie, csrf := updateFixture(t)
			c.Sessions = unreadableSessions(t, c.Now)
			h, err := NewUpdateHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			return h, updateRequest(updateWire, cookie, csrf), func() int { return owner.calls + proofs.proofReads }
		},
		"delete": func(t *testing.T) (http.Handler, *http.Request, func() int) {
			c, owner, proofs, cookie, csrf := deletionFixture(t)
			c.Sessions = unreadableSessions(t, c.Now)
			h, err := NewDeleteHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			return h, deletionRequest(deleteWire, cookie, csrf), func() int { return owner.calls + proofs.proofReads }
		},
		"session update": func(t *testing.T) (http.Handler, *http.Request, func() int) {
			c, owner, _, _, cookie, csrf := sessionUpdateFixture(t)
			c.Sessions = unreadableSessions(t, c.Now)
			h, err := NewSessionUpdateHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			return h, updateRequest(sessionUpdateOptionsWire, cookie, csrf), func() int { return owner.options + owner.completions }
		},
		"session deletion": func(t *testing.T) (http.Handler, *http.Request, func() int) {
			c, owner, _, _, cookie, csrf := sessionDeletionFixture(t)
			c.Sessions = unreadableSessions(t, c.Now)
			h, err := NewSessionDeletionHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			return h, deletionRequest(sessionDeletionOptionsWire, cookie, csrf), func() int { return owner.options }
		},
		"session enrollment": func(t *testing.T) (http.Handler, *http.Request, func() int) {
			c, owner, _, cookie, csrf := sessionEnrollmentFixture(t)
			c.Sessions = unreadableSessions(t, c.Now)
			h, err := NewSessionEnrollmentOptionsHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			return h, enrollmentRequest("register-options", enrollmentAssertionWire, cookie, csrf), func() int { return owner.assertions }
		},
		"inventory": func(t *testing.T) (http.Handler, *http.Request, func() int) {
			c, owner, _, cookie := inventoryFixture(t)
			c.Sessions = unreadableSessions(t, c.Now)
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
			h.ServeHTTP(w, r)
			if w.Code != http.StatusServiceUnavailable || calls() != 0 {
				t.Fatal("a failed session read was not refused as unavailable", w.Code, calls(), w.Body.String())
			}
		})
	}
}
