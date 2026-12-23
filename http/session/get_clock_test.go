package sessionhttp_test

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/session"
)

// A session stamped on the database clock or another host 2s ahead of this
// host still reads as authenticated: GET /v1/session/get returns 200 with the
// session, not 503 and not unauthenticated.
func TestGetHTTPAuthenticatesSessionStampedAheadOfTheClock(t *testing.T) {
	f := newFixture(t, session.CredentialCookie)
	spec, err := f.observation.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	ahead := f.observation.ReadStartedAt.Add(2 * time.Second)
	spec.IssuedAt, spec.LastActivityAt = ahead, ahead
	spec.Authentication.Proof.IssuedAt = ahead.Add(-time.Minute)
	spec.Authentication.Proof.ExpiresAt = ahead.Add(time.Minute)
	record, err := session.NewSession(spec)
	if err != nil {
		t.Fatal(err)
	}
	f.observation.Session = record
	w := serve(t, f, request(f, true))
	if w.Code != 200 {
		t.Fatalf("status=%d", w.Code)
	}
	var got struct {
		Authenticated bool `json:"authenticated"`
	}
	if json.Unmarshal(w.Body.Bytes(), &got) != nil || !got.Authenticated {
		t.Fatal("session stamped 2s ahead read as unauthenticated", w.Body.String())
	}
}

// An anonymous session stamped on the database clock 2s ahead of this host is
// still recognized as a guest rather than failing the read.
func TestGetHTTPRecognizesAnonymousSessionStampedAheadOfTheClock(t *testing.T) {
	g := newGuestReadFixture(t)
	spec, err := g.observation.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	ahead := g.observation.ReadStartedAt.Add(2 * time.Second)
	spec.IssuedAt, spec.LastActivityAt, spec.Authentication.AnonymousAt = ahead, ahead, ahead
	record, err := session.NewSession(spec)
	if err != nil {
		t.Fatal(err)
	}
	g.observation.Session = record
	w := serve(t, g.base, g.request())
	var got struct {
		Anonymous *struct {
			Recognized bool `json:"recognized"`
		} `json:"anonymous"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || got.Anonymous == nil || !got.Anonymous.Recognized {
		t.Fatalf("guest stamped 2s ahead not recognized: status=%d body=%s", w.Code, w.Body.String())
	}
}
