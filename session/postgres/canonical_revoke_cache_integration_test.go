//go:build integration

package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"sync"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
)

// The cache double is at the external effect boundary only. Genuine native
// reader, revocation, audit, outbox and checkpoint transactions run on PostgreSQL.
type canonicalCacheEffect struct {
	mu         sync.Mutex
	projection [32]byte
	err        error
	calls      int
	tenant     identity.TenantID
	sessionID  string
}

func (c *canonicalCacheEffect) LifecycleProjectionDigest() ([32]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.projection, nil
}

func (c *canonicalCacheEffect) Invalidate(ctx context.Context, tenant identity.TenantID, id string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls++
	c.tenant, c.sessionID = tenant, id
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return c.err
}

func (c *canonicalCacheEffect) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.calls
}

func canonicalCacheRequest(t *testing.T, reader *session.SessionService, source canonicalRevokeSessionFixture, target session.Session) session.RevokeOneRequest {
	t.Helper()
	spec, err := target.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	binding := revokeBinding()
	binding.CommandID, _ = identity.NewCommandID()
	correlation, _ := identity.NewCommandID()
	binding.TenantID, binding.UserID, binding.ActorID = spec.TenantID, spec.UserID, identity.ActorID(spec.UserID)
	binding.RecordID, binding.CorrelationID = spec.SessionID, string(correlation)
	op := session.CanonicalRevokeOneOperation()
	binding.OperationID, binding.SchemaID, binding.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
	event, _ := identity.NewLifecycleEventID()
	command, err := session.NewCanonicalRevokeOneCommand(binding, target, event)
	if err != nil {
		t.Fatal(err)
	}
	request, err := reader.PrepareCanonicalRevokeOne(source.caller, command)
	if err != nil {
		t.Fatal(err)
	}
	return request
}

func canonicalCachePublished(t *testing.T, ctx context.Context, pool *database.Pool, request session.RevokeOneRequest) identity.LifecycleEnvelopeV1 {
	t.Helper()
	command, _ := request.Command()
	one, _ := command.CanonicalRevokeOne()
	var payload []byte
	if err := pool.Raw().QueryRow(ctx, `SELECT m.payload FROM public.outbox_messages m JOIN public.identity_outbox_bindings b ON b.effect_id=m.id WHERE b.command_id=$1`, mustCommandBytes(t, one.Binding.CommandID)).Scan(&payload); err != nil {
		t.Fatal(err)
	}
	envelope, err := identity.ParseLifecycleEnvelopeV1(payload)
	if err != nil {
		t.Fatal("actual committed canonical event", err)
	}
	return envelope
}

func installCanonicalCacheMigration(t *testing.T, ctx context.Context, pool *database.Pool) {
	t.Helper()
	history, err := (CanonicalSessionCacheMigrationSource{Schema: "session_store", Version: 9801, ValidationVersion: 9802}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, migration := range history {
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, migration.UpSQL()); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal("optional additive migration", err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
}

func testCanonicalSessionCacheNativeCheckpoint(t *testing.T, ctx context.Context, pool *database.Pool, reader *session.SessionService, config IssueExecutorConfig, seed func(*testing.T, bool) canonicalRevokeSessionFixture) {
	t.Helper()
	plain, err := NewRevokeOneExecutor(pool, RevokeOneExecutorConfig{Execution: config, Sessions: reader})
	if err != nil {
		t.Fatal(err)
	}
	selected, err := NewRevokeOneExecutor(pool, RevokeOneExecutorConfig{Execution: config, Sessions: reader, CanonicalCacheCheckpoint: true})
	if err != nil {
		t.Fatal(err)
	}

	// Default canonical publication still works before the optional expansion.
	source, target := seed(t, false), seed(t, false)
	unselected := canonicalCacheRequest(t, reader, source, target.caller.Session)
	if result, err := plain.ExecuteRevokeOne(ctx, unselected); err != nil || result.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("default publication acquired optional schema dependency", err)
	}
	unselectedEvent := canonicalCachePublished(t, ctx, pool, unselected)

	missingTarget := seed(t, false)
	missing := canonicalCacheRequest(t, reader, source, missingTarget.caller.Session)
	if result, err := selected.ExecuteRevokeOne(ctx, missing); err == nil || result.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("missing selected storage did not roll back", result.Outcome, err)
	}
	missingSpec, _ := missingTarget.caller.Session.Bindings()
	stored, err := plain.owned.native.Get(ctx, missingSpec.TenantID, missingSpec.SessionID)
	if err != nil || stored.Revoked {
		t.Fatal("selected storage failure retained revocation", err)
	}

	installCanonicalCacheMigration(t, ctx, pool)
	cache := &canonicalCacheEffect{projection: [32]byte{0x41}}
	worker, err := NewCanonicalSessionCacheInvalidator(pool, Config{Schema: "session_store", MaximumDuration: 2 * time.Second}, cache)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := worker.Invalidate(ctx, unselectedEvent); err == nil || got != (CanonicalSessionCacheProgress{}) || cache.count() != 0 {
		t.Fatal("old unselected event became admitted checkpoint", got, err)
	}

	newEvent := func(t *testing.T) identity.LifecycleEnvelopeV1 {
		t.Helper()
		source, target := seed(t, false), seed(t, false)
		request := canonicalCacheRequest(t, reader, source, target.caller.Session)
		if result, err := selected.ExecuteRevokeOne(ctx, request); err != nil || result.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("native selected capture", result.Outcome, err)
		}
		event := canonicalCachePublished(t, ctx, pool, request)
		wire, _ := event.MarshalBinary()
		digest := sha256.Sum256(wire)
		var capturedID, capturedDigest []byte
		var before, after string
		if err := pool.Raw().QueryRow(ctx, `SELECT canonical_event_id,canonical_event_digest,before_version::text,after_version::text FROM session_store.session_revocations WHERE tenant_id=$1 AND command_id=$2`, string(event.Record().TenantID), mustCommandBytes(t, event.Record().CommandID)).Scan(&capturedID, &capturedDigest, &before, &after); err != nil {
			t.Fatal(err)
		}
		wantID, _ := base64.RawURLEncoding.DecodeString(string(event.Record().EventID))
		if string(capturedID) != string(wantID) || string(capturedDigest) != string(digest[:]) || before != "7" || after != "8" {
			t.Fatal("capture did not retain actual outbox bytes and native successor")
		}
		return event
	}

	t.Run("unknown cache effect stays pending and exact replay confirms", func(t *testing.T) {
		event := newEvent(t)
		pending := CanonicalSessionCacheProgress{MutationVersion: 8}
		if got, err := worker.Status(ctx, event); err != nil || got != pending {
			t.Fatal("initial pending", got, err)
		}
		cache.err = errors.New("reply unknown")
		if got, err := worker.Invalidate(ctx, event); err == nil || got != (CanonicalSessionCacheProgress{}) {
			t.Fatal("unknown effect confirmed", got, err)
		}
		cache.err = nil
		if got, err := worker.Status(ctx, event); err != nil || got != pending {
			t.Fatal("unknown effect changed status", got, err)
		}
		foreignCache := &canonicalCacheEffect{projection: [32]byte{0x42}}
		foreign, err := NewCanonicalSessionCacheInvalidator(pool, Config{Schema: "session_store", MaximumDuration: time.Second}, foreignCache)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := foreign.Invalidate(ctx, event); err == nil || got != (CanonicalSessionCacheProgress{}) || foreignCache.count() != 0 {
			t.Fatal("pending projection was replaced", got, err)
		}
		want := CanonicalSessionCacheProgress{CheckpointVersion: 1, MutationVersion: 8}
		if got, err := worker.Invalidate(ctx, event); err != nil || got != want {
			t.Fatal("exact retry", got, err)
		}
		if cache.tenant != event.Record().TenantID || cache.sessionID != string(event.Record().AggregateID) {
			t.Fatal("cache effect changed original scope")
		}
		before := cache.count()
		restarted, err := NewCanonicalSessionCacheInvalidator(pool, Config{Schema: "session_store", MaximumDuration: time.Second}, cache)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := restarted.Invalidate(ctx, event); err != nil || got != want || cache.count() != before {
			t.Fatal("restart/replay lost retained confirmation", got, err)
		}
		original, err := plain.owned.native.Get(ctx, event.Record().TenantID, string(event.Record().AggregateID))
		if err != nil || !original.Revoked {
			t.Fatal("cache confirmation restored session", err)
		}
		spec, _ := original.Session.Bindings()
		if spec.Version != 7 {
			t.Fatal("cache confirmation rewrote stored source version")
		}
	})

	t.Run("conflicting identity bytes tenant session and versions have no effect", func(t *testing.T) {
		event := newEvent(t)
		for name, mutate := range map[string]func(*identity.LifecycleEnvelopeSpecV1){
			"event":   func(s *identity.LifecycleEnvelopeSpecV1) { s.EventID, _ = identity.NewLifecycleEventID() },
			"command": func(s *identity.LifecycleEnvelopeSpecV1) { s.CommandID, _ = identity.NewCommandID() },
			"tenant": func(s *identity.LifecycleEnvelopeSpecV1) {
				id, _ := identity.NewSubjectID()
				s.TenantID = identity.TenantID(id)
			},
			"session":    func(s *identity.LifecycleEnvelopeSpecV1) { s.AggregateID, _ = identity.NewSubjectID() },
			"gap":        func(s *identity.LifecycleEnvelopeSpecV1) { s.SessionRevoked.BeforeVersion++; s.AggregateVersion++ },
			"regression": func(s *identity.LifecycleEnvelopeSpecV1) { s.SessionRevoked.BeforeVersion--; s.AggregateVersion-- },
			"bytes":      func(s *identity.LifecycleEnvelopeSpecV1) { s.OccurredAtMicroseconds++ },
			"minor":      func(s *identity.LifecycleEnvelopeSpecV1) { s.SchemaMinor++ },
		} {
			t.Run(name, func(t *testing.T) {
				spec := event.Record()
				mutate(&spec)
				changed, err := identity.NewLifecycleEnvelopeV1(spec)
				if err != nil {
					t.Fatal("test must retain valid closed event shape", err)
				}
				before := cache.count()
				if got, err := worker.Invalidate(ctx, changed); err == nil || got != (CanonicalSessionCacheProgress{}) || cache.count() != before {
					t.Fatal("conflicting event mutated cache", got, err)
				}
			})
		}
	})

	t.Run("confirmation commit ambiguity never returns tentative progress", func(t *testing.T) {
		event := newEvent(t)
		if _, err := pool.Raw().Exec(ctx, `CREATE FUNCTION session_store.reject_cache_confirmation() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.cache_confirmed_at IS NOT NULL THEN RAISE EXCEPTION 'fixture commit ambiguity'; END IF; RETURN NEW; END $$;
CREATE CONSTRAINT TRIGGER reject_cache_confirmation AFTER UPDATE ON session_store.session_revocations DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION session_store.reject_cache_confirmation()`); err != nil {
			t.Fatal(err)
		}
		got, err := worker.Invalidate(ctx, event)
		if !errors.Is(err, ErrCanonicalSessionCacheOutcomeUnknown) || got != (CanonicalSessionCacheProgress{}) {
			t.Fatal("ambiguous confirmation disclosed progress", got, err)
		}
		if status, err := worker.Status(ctx, event); err != nil || status != (CanonicalSessionCacheProgress{MutationVersion: 8}) {
			t.Fatal("ambiguous commit did not retain pending", status, err)
		}
		if _, err := pool.Raw().Exec(ctx, `DROP TRIGGER reject_cache_confirmation ON session_store.session_revocations; DROP FUNCTION session_store.reject_cache_confirmation()`); err != nil {
			t.Fatal(err)
		}
		before := cache.count()
		if got, err := worker.Invalidate(ctx, event); err != nil || got.CheckpointVersion != 1 || cache.count() != before+1 {
			t.Fatal("ambiguous result was not safely replayed", got, err)
		}
	})

	t.Run("concurrent exact deliveries share one immutable checkpoint", func(t *testing.T) {
		event := newEvent(t)
		type outcome struct {
			progress CanonicalSessionCacheProgress
			err      error
		}
		results := make(chan outcome, 2)
		var running sync.WaitGroup
		for range 2 {
			running.Go(func() { progress, err := worker.Invalidate(ctx, event); results <- outcome{progress, err} })
		}
		running.Wait()
		close(results)
		for got := range results {
			if got.err != nil || got.progress != (CanonicalSessionCacheProgress{CheckpointVersion: 1, MutationVersion: 8}) {
				t.Fatal("concurrent exact delivery", got.progress, got.err)
			}
		}
		for _, query := range []string{
			`UPDATE session_store.session_revocations SET canonical_event_id=decode(repeat('01',16),'hex') WHERE tenant_id=$1 AND command_id=$2`,
			`UPDATE session_store.session_revocations SET cache_projection_digest=NULL,cache_confirmed_at=NULL WHERE tenant_id=$1 AND command_id=$2`,
			`DELETE FROM session_store.session_revocations WHERE tenant_id=$1 AND command_id=$2`,
		} {
			if _, err := pool.Raw().Exec(ctx, query, string(event.Record().TenantID), mustCommandBytes(t, event.Record().CommandID)); err == nil {
				t.Fatal("retained canonical checkpoint was mutable")
			}
		}
	})
	t.Run("bounded point query plans", func(t *testing.T) {
		testCanonicalSessionCacheQueryBounds(t, ctx, pool)
	})
}
