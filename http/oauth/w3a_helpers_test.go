package oauthhttp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/session"
)

// w3aExpireAfter returns a handler clock that reports fresh for its first n
// readings and one hour later afterwards, past the fixture session's validity.
// Session reads and rate admission use the fixture's own clock, so each
// reading is one of the handler's own freshness checks.
func w3aExpireAfter(fresh time.Time, n int32) func() time.Time {
	var calls atomic.Int32
	return func() time.Time {
		if calls.Add(1) <= n {
			return fresh
		}
		return fresh.Add(time.Hour)
	}
}

type w3aFailingSessionReader struct{}

func (w3aFailingSessionReader) ObserveSession(context.Context, session.SessionLookup) (session.SessionObservation, error) {
	return session.SessionObservation{}, errors.New("synthetic session store outage")
}

// w3aFailingSessions is the fixture's session service over a store that fails
// every read, so Get returns an outage instead of a session.
func w3aFailingSessions(t *testing.T, f *providerAccessTokenTestFixture) *session.SessionService {
	t.Helper()
	key, err := session.NewDigestKey(1, []byte(strings.Repeat("d", 32)))
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := session.NewSessionService(w3aFailingSessionReader{}, session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: "identity-service", Clock: f.clock, MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{key}})
	if err != nil {
		t.Fatal(err)
	}
	return sessions
}

// w3aRefusal requires an exact status and JSON error code.
func w3aRefusal(t *testing.T, w *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	var body struct {
		Error string `json:"error"`
	}
	if w.Code != status || json.Unmarshal(w.Body.Bytes(), &body) != nil || body.Error != code {
		t.Fatalf("want %d %s, got %d %s", status, code, w.Code, w.Body.String())
	}
}
