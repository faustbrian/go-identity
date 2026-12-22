package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

func canonicalFamilyStored(t testing.TB, e identity.LifecycleEnvelopeV1) storedCanonicalFamilyCache {
	t.Helper()
	s := e.Record()
	wire, err := e.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	id, _ := base64.RawURLEncoding.DecodeString(string(s.EventID))
	digest := sha256.Sum256(wire)
	return storedCanonicalFamilyCache{purpose: session.CanonicalRevokeFamilyOperation().OperationID, familyID: string(s.AggregateID), before: "7", after: "8", eventID: id, eventDigest: digest[:]}
}

func TestCanonicalFamilyCacheRequiresExactNativeEventAndConfirmation(t *testing.T) {
	e := canonicalFamilyEnvelope(t)
	projection := [32]byte{1}
	stored := canonicalFamilyStored(t, e)
	want := CanonicalSessionCacheProgress{MutationVersion: 8}
	if got, err := stored.progress(e, projection); err != nil || got != want {
		t.Fatal("exact unconfirmed family event rejected", got, err)
	}
	stored.projection = append([]byte(nil), projection[:]...)
	if got, err := stored.progress(e, projection); err != nil || got != want {
		t.Fatal("bound pending family event changed", got, err)
	}
	moved := stored
	moved.projection = make([]byte, 32)
	if got, err := moved.progress(e, projection); err == nil || got != (CanonicalSessionCacheProgress{}) {
		t.Fatal("pending family event bound to another projection became progress", got, err)
	}
	stored.confirmedAt = time.Date(2026, 12, 21, 0, 0, 1, 0, time.UTC)
	want.CheckpointVersion = 1
	moved.confirmedAt = stored.confirmedAt
	if got, err := moved.progress(e, projection); err != nil || got != want {
		t.Fatal("confirmed family history depended on the current projection", got, err)
	}
	if got, err := stored.progress(e, projection); err != nil || got != want {
		t.Fatal("exact confirmed family event rejected", got, err)
	}
	for name, edit := range map[string]func(*storedCanonicalFamilyCache){
		"single-session purpose":          func(s *storedCanonicalFamilyCache) { s.purpose = "identity.session.revoke-one" },
		"foreign family":                  func(s *storedCanonicalFamilyCache) { s.familyID = "other" },
		"version gap":                     func(s *storedCanonicalFamilyCache) { s.before = "6" },
		"version regression":              func(s *storedCanonicalFamilyCache) { s.after = "7" },
		"noncanonical version":            func(s *storedCanonicalFamilyCache) { s.after = "08" },
		"different event":                 func(s *storedCanonicalFamilyCache) { s.eventID = make([]byte, 16) },
		"conflicting bytes":               func(s *storedCanonicalFamilyCache) { s.eventDigest = make([]byte, 32) },
		"confirmation without projection": func(s *storedCanonicalFamilyCache) { s.projection = nil },
	} {
		t.Run(name, func(t *testing.T) {
			changed := stored
			edit(&changed)
			if got, err := changed.progress(e, projection); err == nil || got != (CanonicalSessionCacheProgress{}) {
				t.Fatal("conflicting family history became progress", got, err)
			}
		})
	}
}

func TestCanonicalFamilyCacheRejectsUnownedInputWithoutEffects(t *testing.T) {
	var invalidator *CanonicalFamilyCacheInvalidator
	for _, event := range []identity.LifecycleEnvelopeV1{{}, canonicalFamilyEnvelope(t), canonicalCacheEnvelope(t)} {
		if got, err := invalidator.Invalidate(t.Context(), event); err == nil || got != (CanonicalSessionCacheProgress{}) {
			t.Fatal("nil family owner applied cache effect", got, err)
		}
		if got, err := invalidator.Status(t.Context(), event); err == nil || got != (CanonicalSessionCacheProgress{}) {
			t.Fatal("nil family owner disclosed progress", got, err)
		}
	}
}

func TestCanonicalFamilyCacheRejectsChangedEnvelopeIdentity(t *testing.T) {
	original := canonicalFamilyEnvelope(t)
	stored := canonicalFamilyStored(t, original)
	for name, edit := range map[string]func(*identity.LifecycleEnvelopeSpecV1){
		"tenant":     func(s *identity.LifecycleEnvelopeSpecV1) { s.TenantID = "CQkJCQkJCQkJCQkJCQkJCQ" },
		"command":    func(s *identity.LifecycleEnvelopeSpecV1) { s.CommandID = "CQkJCQkJCQkJCQkJCQkJCQ" },
		"family":     func(s *identity.LifecycleEnvelopeSpecV1) { s.AggregateID = "CQkJCQkJCQkJCQkJCQkJCQ" },
		"event":      func(s *identity.LifecycleEnvelopeSpecV1) { s.EventID = "CQkJCQkJCQkJCQkJCQkJCQ" },
		"wire minor": func(s *identity.LifecycleEnvelopeSpecV1) { s.SchemaMinor = 1 },
		"version": func(s *identity.LifecycleEnvelopeSpecV1) {
			s.SessionFamilyRevoked.BeforeVersion++
			s.AggregateVersion++
		},
	} {
		t.Run(name, func(t *testing.T) {
			spec := original.Record()
			edit(&spec)
			changed, err := identity.NewLifecycleEnvelopeV1(spec)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := stored.progress(changed, [32]byte{1}); err == nil || got != (CanonicalSessionCacheProgress{}) {
				t.Fatal("changed family identity/wire became progress", got, err)
			}
		})
	}
}

func TestCanonicalFamilyMigrationRejectsInvalidOrCancelledInput(t *testing.T) {
	for _, source := range []CanonicalFamilyCacheMigrationSource{{}, {Schema: "session_store", Version: 1, ValidationVersion: 1}, {Schema: "invalid.name", Version: 1, ValidationVersion: 2}} {
		if history, err := source.Load(t.Context()); err == nil || history != nil {
			t.Fatal("invalid source produced usable history")
		}
	}
	source := CanonicalFamilyCacheMigrationSource{Schema: "session_store", Version: 1, ValidationVersion: 2}
	//glippy:ignore nil-context -- this test proves a nil context is rejected.
	if history, err := source.Load(nil); err == nil || history != nil {
		t.Fatal("nil context produced history")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if history, err := source.Load(ctx); err == nil || history != nil {
		t.Fatal("cancelled source produced history")
	}
}
