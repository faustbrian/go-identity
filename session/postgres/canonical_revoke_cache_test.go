package postgres

import (
	"crypto/sha256"
	"encoding/base64"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

func canonicalCacheEnvelope(t testing.TB) identity.LifecycleEnvelopeV1 {
	t.Helper()
	e, err := identity.NewLifecycleEnvelopeV1(identity.LifecycleEnvelopeSpecV1{
		EventID: "AQEBAQEBAQEBAQEBAQEBAQ", CommandID: "AgICAgICAgICAgICAgICAg",
		Schema: identity.LifecycleSessionRevokedV1, SchemaMajor: 1,
		AggregateKind: identity.LifecycleAggregateSessionV1, AggregateID: "AwMDAwMDAwMDAwMDAwMDAw",
		AggregateVersion: 8, TenantID: "BAQEBAQEBAQEBAQEBAQEBA", PolicyVersion: 1,
		OccurredAtMicroseconds: time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC).UnixMicro(),
		Actor:                  identity.LifecycleActorV1{Kind: authorization.SubjectUser, ID: "BQUFBQUFBQUFBQUFBQUFBQ"},
		CorrelationID:          "BgYGBgYGBgYGBgYGBgYGBg",
		SessionRevoked:         identity.LifecycleSessionRevokedPayloadV1{BeforeVersion: 7},
	})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func canonicalCacheStored(t testing.TB, e identity.LifecycleEnvelopeV1) storedCanonicalSessionCache {
	t.Helper()
	s := e.Record()
	wire, err := e.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	event, _ := base64.RawURLEncoding.DecodeString(string(s.EventID))
	digest := sha256.Sum256(wire)
	return storedCanonicalSessionCache{purpose: session.CanonicalRevokeOneOperation().OperationID, sessionID: string(s.AggregateID), before: "7", after: "8", eventID: event, eventDigest: digest[:]}
}

func TestCanonicalSessionCacheCheckpointRequiresExactNativeEventAndSuccessor(t *testing.T) {
	e := canonicalCacheEnvelope(t)
	projection := [32]byte{1}
	stored := canonicalCacheStored(t, e)
	want := CanonicalSessionCacheProgress{MutationVersion: 8}
	if got, err := stored.progress(e, projection); err != nil || got != want {
		t.Fatal("unconfirmed exact event", got, err)
	}
	stored.projection = append([]byte(nil), projection[:]...)
	if got, err := stored.progress(e, projection); err != nil || got != want {
		t.Fatal("bound pending event", got, err)
	}
	stored.confirmedAt = time.Date(2026, 12, 21, 0, 0, 1, 0, time.UTC)
	want.CheckpointVersion = 1
	if got, err := stored.progress(e, projection); err != nil || got != want {
		t.Fatal("confirmed exact event", got, err)
	}
	for name, mutate := range map[string]func(*storedCanonicalSessionCache){
		"foreign operation":               func(s *storedCanonicalSessionCache) { s.purpose = "identity.admin.session-revoke" },
		"foreign session":                 func(s *storedCanonicalSessionCache) { s.sessionID = "other" },
		"version gap":                     func(s *storedCanonicalSessionCache) { s.before = "6" },
		"version regression":              func(s *storedCanonicalSessionCache) { s.after = "7" },
		"noncanonical version":            func(s *storedCanonicalSessionCache) { s.after = "08" },
		"different event":                 func(s *storedCanonicalSessionCache) { s.eventID = make([]byte, 16) },
		"conflicting bytes":               func(s *storedCanonicalSessionCache) { s.eventDigest = make([]byte, 32) },
		"foreign projection":              func(s *storedCanonicalSessionCache) { s.projection = make([]byte, 32) },
		"confirmation without projection": func(s *storedCanonicalSessionCache) { s.projection = nil },
	} {
		t.Run(name, func(t *testing.T) {
			changed := stored
			mutate(&changed)
			if got, err := changed.progress(e, projection); err == nil || got != (CanonicalSessionCacheProgress{}) {
				t.Fatal("conflicting history became progress", got, err)
			}
		})
	}
}

func TestCanonicalSessionCacheInvalidatorRejectsUnownedInputWithoutEffects(t *testing.T) {
	var invalidator *CanonicalSessionCacheInvalidator
	for _, e := range []identity.LifecycleEnvelopeV1{{}, canonicalCacheEnvelope(t)} {
		if got, err := invalidator.Invalidate(t.Context(), e); err == nil || got != (CanonicalSessionCacheProgress{}) {
			t.Fatal("nil owner invalidation", got, err)
		}
		if got, err := invalidator.Status(t.Context(), e); err == nil || got != (CanonicalSessionCacheProgress{}) {
			t.Fatal("nil owner status", got, err)
		}
	}
}
