//go:build integration

package postgres

import (
	"context"
	"crypto/sha256"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
)

type canonicalFamilyEffect struct{ canonicalCacheEffect }

func (c *canonicalFamilyEffect) InvalidateFamily(ctx context.Context, tenant identity.TenantID, id string) error {
	return c.Invalidate(ctx, tenant, id)
}

type canonicalFamilyFixture struct {
	input                     FamilyReplayInput
	source, sibling           session.GetRequest
	snapshot, siblingSnapshot session.Session
	expires                   time.Time
}

// Reuse existing-session fixture custody and a real original rotation. No
// synthetic replay proof, cache-only sibling or alternative issuer is used.
func prepareCanonicalFamilyFixture(t *testing.T, ctx context.Context, pool *database.Pool, reader *session.SessionService, config IssueExecutorConfig, key session.DigestKey, seed func(*testing.T, bool) canonicalRevokeSessionFixture) canonicalFamilyFixture {
	t.Helper()
	original := seed(t, false)
	spec, _ := original.caller.Session.Bindings()
	spec.IssuedAt, spec.LastActivityAt = spec.IssuedAt.Add(-5*time.Minute), spec.LastActivityAt.Add(-5*time.Minute)
	spec.Authentication.Proof.IssuedAt, spec.Authentication.Proof.ExpiresAt = spec.Authentication.Proof.IssuedAt.Add(-5*time.Minute), spec.Authentication.Proof.ExpiresAt.Add(-5*time.Minute)
	aged, err := session.NewSession(spec)
	if err != nil {
		t.Fatal(err)
	}
	payload, expiry, err := encodeRecord(aged)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE session_store.sessions SET record=$1::jsonb,expires_at=$2 WHERE tenant_id=$3 AND session_id=$4`, string(payload), expiry, string(spec.TenantID), spec.SessionID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE session_store.families SET issued_at=$1 WHERE tenant_id=$2 AND family_id=$3`, spec.IssuedAt.Format(storedTimeLayout), string(spec.TenantID), spec.FamilyID); err != nil {
		t.Fatal(err)
	}
	caller, err := reader.Get(ctx, original.input)
	if err != nil || !caller.Authenticated || !caller.NeedsRefresh {
		t.Fatal("original rotation source admission", err)
	}
	sibling := spec
	siblingID, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	sibling.SessionID = string(siblingID)
	siblingToken, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	sibling.Lookup, err = siblingToken.Digest(key, string(spec.TenantID))
	if err != nil {
		t.Fatal(err)
	}
	keys, err := SessionAuthorityKeys(spec.TenantID, spec.UserID, spec.FamilyID, sibling.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	vector, _ := sibling.Authority.Bindings()
	vector.Session.ScopeKey = keys.Session
	sibling.Authority, err = session.NewAuthoritySnapshot(vector)
	if err != nil {
		t.Fatal(err)
	}
	siblingRecord, err := session.NewSession(sibling)
	if err != nil {
		t.Fatal(err)
	}
	payload, expiry, err = encodeRecord(siblingRecord)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO session_store.sessions(tenant_id,session_id,user_id,family_id,version,family_version,state,digest_version,digest,expires_at,record) VALUES($1,$2,$3,$4,7,1,'active',1,$5,$6,$7::jsonb)`, string(spec.TenantID), sibling.SessionID, string(spec.UserID), spec.FamilyID, sibling.Lookup.Sum[:], expiry, string(payload)); err != nil {
		t.Fatal(err)
	}
	siblingCredential, err := session.NewCredential(session.CredentialBearer, siblingToken)
	if err != nil {
		t.Fatal(err)
	}
	siblingInput := session.GetRequest{TenantID: spec.TenantID, Credential: siblingCredential}
	if got, err := reader.Get(ctx, siblingInput); err != nil || !got.Authenticated {
		t.Fatal("real native sibling admission", err)
	}
	next := spec
	next.Version++
	next.LastActivityAt = time.Now().UTC()
	nextToken, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	next.Lookup, err = nextToken.Digest(key, string(spec.TenantID))
	if err != nil {
		t.Fatal(err)
	}
	vector, _ = next.Authority.Bindings()
	vector.Session.Version = next.Version
	next.Authority, err = session.NewAuthoritySnapshot(vector)
	if err != nil {
		t.Fatal(err)
	}
	successor, err := session.NewSession(next)
	if err != nil {
		t.Fatal(err)
	}
	rotationID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	binding := identity.CommandBinding{CommandID: rotationID, TenantID: spec.TenantID, UserID: spec.UserID, ActorID: identity.ActorID(spec.UserID), ActorKind: authorization.SubjectUser,
		OperationID: session.RotateOperation().OperationID, RecordID: spec.SessionID, PolicyID: config.PolicyID, PolicyVersion: config.PolicyVersion, SchemaID: session.RotateOperation().SchemaID, SchemaVersion: 1, CorrelationID: string(rotationID)}
	command, err := session.NewRotateCommand(binding, caller.Session, successor)
	if err != nil {
		t.Fatal(err)
	}
	request, err := reader.PrepareRotation(caller, command)
	if err != nil {
		t.Fatal(err)
	}
	executor, err := NewRotationExecutor(pool, RotationExecutorConfig{Execution: config, Sessions: reader})
	if err != nil {
		t.Fatal(err)
	}
	if result, err := executor.ExecuteRotation(ctx, request); err != nil || result.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("genuine source retirement", err)
	}
	nextCredential, err := session.NewCredential(session.CredentialBearer, nextToken)
	if err != nil {
		t.Fatal(err)
	}
	nextInput := session.GetRequest{TenantID: spec.TenantID, Credential: nextCredential}
	if got, err := reader.Get(ctx, nextInput); err != nil || !got.Authenticated {
		t.Fatal("genuine rotated successor admission", err)
	}
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	event, err := identity.NewLifecycleEventID()
	if err != nil {
		t.Fatal(err)
	}
	life, _ := aged.Lifetime(spec.LastActivityAt)
	return canonicalFamilyFixture{input: FamilyReplayInput{TenantID: spec.TenantID, Token: original.token, CommandID: id, CorrelationID: string(id), LifecycleEventID: event}, source: nextInput, sibling: siblingInput, snapshot: successor, siblingSnapshot: siblingRecord, expires: life.AbsoluteExpiresAt}
}

func installCanonicalFamilyMigration(t *testing.T, ctx context.Context, pool *database.Pool, source migrations.Source) {
	t.Helper()
	history, err := source.Load(ctx)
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
			t.Fatal("family prerequisite migration", err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
}

func canonicalFamilyPublished(t *testing.T, ctx context.Context, pool *database.Pool, result identity.CommandResult) identity.LifecycleEnvelopeV1 {
	t.Helper()
	var payload []byte
	if err := pool.Raw().QueryRow(ctx, `SELECT m.payload FROM public.outbox_messages m JOIN public.identity_outbox_bindings b ON b.effect_id=m.id WHERE b.command_id=$1`, mustCommandBytes(t, result.Binding.CommandID)).Scan(&payload); err != nil {
		t.Fatal(err)
	}
	event, err := identity.ParseLifecycleEnvelopeV1(payload)
	if err != nil {
		t.Fatal("actual original family outbox event", err)
	}
	return event
}

func testCanonicalFamilyNativeCheckpoint(t *testing.T, ctx context.Context, pool *database.Pool, reader *session.SessionService, config IssueExecutorConfig, seed func(*testing.T, bool) canonicalRevokeSessionFixture) {
	t.Helper()
	installCanonicalFamilyMigration(t, ctx, pool, RotationMigrationSource{Schema: "session_store", Version: 9810})
	key, err := session.NewDigestKey(1, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	actor := identity.ActorID("BAQEBAQEBAQEBAQEBAQEBA")
	guardConfig := FamilyReplayGuardConfig{Execution: config, LookupKeys: []session.DigestKey{key}, ActorID: actor, CanonicalLifecycle: true, CanonicalCacheCheckpoint: true}
	newGuard := func(cfg FamilyReplayGuardConfig) *FamilyReplayGuard {
		t.Helper()
		guard, err := NewFamilyReplayGuard(pool, cfg)
		if err != nil {
			t.Fatal(err)
		}
		return guard
	}
	prepare := func() canonicalFamilyFixture {
		t.Helper()
		return prepareCanonicalFamilyFixture(t, ctx, pool, reader, config, key, seed)
	}
	native, err := NewRepository(pool, config.Repository)
	if err != nil {
		t.Fatal(err)
	}
	assertActive := func(f canonicalFamilyFixture, want bool) {
		t.Helper()
		for _, original := range []struct {
			input  session.GetRequest
			record session.Session
		}{{f.source, f.snapshot}, {f.sibling, f.siblingSnapshot}} {
			if got, err := reader.Get(ctx, original.input); err != nil || got.Authenticated != want {
				t.Fatal("family sibling authority changed unexpectedly", want, err)
			}
			spec, err := original.record.Bindings()
			if err != nil {
				t.Fatal(err)
			}
			stored, err := native.Get(ctx, spec.TenantID, spec.SessionID)
			familyVersion := spec.FamilyVersion
			if !want {
				familyVersion++
			}
			if err != nil || stored.Revoked || stored.FamilyRevoked == want || stored.CurrentFamilyVersion != familyVersion {
				t.Fatal("family/session effect disagrees with original authority", err)
			}
			before, _, err := encodeRecord(original.record)
			if err != nil {
				t.Fatal(err)
			}
			after, _, err := encodeRecord(stored.Session)
			if err != nil || string(before) != string(after) {
				t.Fatal("family operation rewrote original sibling snapshot or lifetime", err)
			}
		}
	}
	plainConfig := guardConfig
	plainConfig.CanonicalCacheCheckpoint = false
	unselected := prepare()
	plain, err := newGuard(plainConfig).CheckReplay(ctx, unselected.input)
	if err != nil || plain.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("event-only profile depends on optional family cache schema", err)
	}
	unselectedEvent := canonicalFamilyPublished(t, ctx, pool, plain)
	missing := prepare()
	if result, err := newGuard(guardConfig).CheckReplay(ctx, missing.input); err == nil || result.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("missing optional family checkpoint storage did not roll back", err)
	}
	assertActive(missing, true)
	installCanonicalFamilyMigration(t, ctx, pool, CanonicalFamilyCacheMigrationSource{Schema: "session_store", Version: 9811, ValidationVersion: 9812})
	effect := &canonicalFamilyEffect{canonicalCacheEffect: canonicalCacheEffect{projection: [32]byte{0x51}}}
	consumer := func() *CanonicalFamilyCacheInvalidator {
		t.Helper()
		worker, err := NewCanonicalFamilyCacheInvalidator(pool, Config{Schema: "session_store", MaximumDuration: 2 * time.Second}, effect)
		if err != nil {
			t.Fatal(err)
		}
		return worker
	}
	if got, err := consumer().Invalidate(ctx, unselectedEvent); err == nil || got != (CanonicalSessionCacheProgress{}) || effect.count() != 0 {
		t.Fatal("uncaptured family event reached cache", got, err)
	}
	for _, mode := range []string{"foreign tenant", "expired source", "denied policy", "audit rollback", "outbox rollback", "ambiguous native commit"} {
		t.Run(mode, func(t *testing.T) {
			f := prepareCanonicalFamilyFixture(t, ctx, pool, reader, config, key, seed)
			cfg, input := guardConfig, f.input
			switch mode {
			case "foreign tenant":
				input.TenantID = "CQkJCQkJCQkJCQkJCQkJCQ"
			case "expired source":
				cfg.Execution.Clock = issueTestClock{now: f.expires}
			case "denied policy":
				cfg.Execution.Authorization = issueDecision(func(context.Context, authorization.DecisionContext) (authorization.Decision, error) {
					return authorization.Decision{Outcome: authorization.Deny, Revision: 1}, nil
				})
			case "audit rollback":
				if _, err := pool.Raw().Exec(ctx, `CREATE FUNCTION public.reject_canonical_family_audit() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN RAISE EXCEPTION 'fixture rejection';END$$;CREATE TRIGGER reject_canonical_family_audit BEFORE INSERT ON audit.identity_command_bindings FOR EACH ROW EXECUTE FUNCTION public.reject_canonical_family_audit()`); err != nil {
					t.Fatal(err)
				}
				defer func() {
					if _, err := pool.Raw().Exec(ctx, `DROP TRIGGER reject_canonical_family_audit ON audit.identity_command_bindings;DROP FUNCTION public.reject_canonical_family_audit()`); err != nil {
						t.Error(err)
					}
				}()
			case "ambiguous native commit":
				if _, err := pool.Raw().Exec(ctx, `CREATE FUNCTION public.reject_canonical_family_commit() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN RAISE EXCEPTION 'fixture rejection';END$$;CREATE CONSTRAINT TRIGGER reject_canonical_family_commit AFTER INSERT ON session_store.family_revocations DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.reject_canonical_family_commit()`); err != nil {
					t.Fatal(err)
				}
				defer func() {
					if _, err := pool.Raw().Exec(ctx, `DROP TRIGGER reject_canonical_family_commit ON session_store.family_revocations;DROP FUNCTION public.reject_canonical_family_commit()`); err != nil {
						t.Error(err)
					}
				}()
			case "outbox rollback":
				if _, err := pool.Raw().Exec(ctx, `CREATE FUNCTION public.reject_canonical_family_outbox() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN RAISE EXCEPTION 'fixture rejection';END$$;CREATE TRIGGER reject_canonical_family_outbox BEFORE INSERT ON public.identity_outbox_bindings FOR EACH ROW EXECUTE FUNCTION public.reject_canonical_family_outbox()`); err != nil {
					t.Fatal(err)
				}
				defer func() {
					if _, err := pool.Raw().Exec(ctx, `DROP TRIGGER reject_canonical_family_outbox ON public.identity_outbox_bindings;DROP FUNCTION public.reject_canonical_family_outbox()`); err != nil {
						t.Error(err)
					}
				}()
			}
			result, err := newGuard(cfg).CheckReplay(ctx, input)
			neutral := mode == "foreign tenant" || mode == "expired source"
			if neutral && (err != nil || result.Binding.CommandID != "") || !neutral && (err == nil || result.Outcome == identity.CommitOutcomeCommitted) {
				t.Fatal("denied/neutral replay claimed a family mutation", err)
			}
			assertActive(f, true)
			var mutations, events, audits int
			if err := pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM session_store.family_revocations WHERE command_id=$1),(SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=$1),(SELECT count(*) FROM audit.identity_command_bindings WHERE command_id=$1)`, mustCommandBytes(t, f.input.CommandID)).Scan(&mutations, &events, &audits); err != nil || mutations != 0 || events != 0 {
				t.Fatal("denied family retained a native mutation or lifecycle event", mutations, events, err)
			}
			expectedAudits := 0
			if mode == "outbox rollback" {
				// Coordinator.Abort retains a classified failure audit only after
				// proving domain rollback; that record is not a successful effect.
				expectedAudits = 1
				if result.Outcome != identity.CommitOutcomeNotCommitted {
					t.Fatal("outbox failure did not prove rollback")
				}
				var canonical []byte
				if err := pool.Raw().QueryRow(ctx, `SELECT r.canonical_record FROM audit.records r JOIN audit.identity_command_bindings b ON b.event_id=r.record_id WHERE b.command_id=$1`, mustCommandBytes(t, f.input.CommandID)).Scan(&canonical); err != nil {
					t.Fatal("retained failure audit unavailable", err)
				}
				record, err := audit.ParseCanonicalJSON(canonical, audit.DefaultLimits())
				source, _ := f.snapshot.Bindings()
				if err != nil || record.Outcome() != audit.OutcomeFailed || record.ReasonCode() != "provider_unavailable" || !record.Changes().NoChange() || record.Action() != "identity.session.revoke" || record.Actor().Kind() != audit.ActorService || record.Actor().ID() != string(actor) || record.Subject().ID() != source.FamilyID || record.Attributes()["aggregate.before_version"] != "1" || record.Attributes()["aggregate.after_version"] != "1" || record.Attributes()["retention.class"] != "protected" {
					t.Fatal("retained audit is not the exact no-change family failure", err)
				}
			}
			if audits != expectedAudits {
				t.Fatal("family failure audit count", audits, expectedAudits)
			}
			if mode == "ambiguous native commit" {
				if result.Outcome != identity.CommitOutcomeUnknown {
					t.Fatal("native commit failure falsely proved rollback")
				}
				q, caller := familyReplayRecoveryScope(result.Binding, config.PolicyVersion)
				if got, err := newGuard(guardConfig).RecoverReplayCommand(ctx, q, caller); err != nil || got.Outcome != identity.CommitOutcomeInProgress {
					t.Fatal("live pending canonical family recovery changed outcome", err)
				}
				if _, err := pool.Raw().Exec(ctx, `UPDATE identity.commands SET lease_until=clock_timestamp()-interval '1 second' WHERE command_id=$1`, mustCommandBytes(t, f.input.CommandID)); err != nil {
					t.Fatal(err)
				}
				if got, err := newGuard(guardConfig).RecoverReplayCommand(ctx, q, caller); err == nil || got.Outcome != identity.CommitOutcomeNotCommitted || got.Feature == nil || got.Feature.Operation != session.CanonicalRevokeFamilyOperation() {
					t.Fatal("canonical family participant absence not reconciled", err)
				}
			}
		})
	}
	f := prepare()
	guard := newGuard(guardConfig)
	result, err := guard.CheckReplay(ctx, f.input)
	if err != nil || result.Outcome != identity.CommitOutcomeCommitted || result.Feature == nil || result.Feature.Operation != session.CanonicalRevokeFamilyOperation() {
		t.Fatal("guarded original family mutation", err)
	}
	assertActive(f, false)
	event := canonicalFamilyPublished(t, ctx, pool, result)
	spec := event.Record()
	original, _ := f.snapshot.Bindings()
	if spec.EventID != f.input.LifecycleEventID || spec.AggregateID != identity.SubjectID(original.FamilyID) || spec.AggregateVersion != 2 || spec.SessionFamilyRevoked.BeforeVersion != 1 || spec.Actor.ID != identity.SubjectID(actor) || spec.Actor.Kind != authorization.SubjectServiceAccount {
		t.Fatal("family publication changed original actor/event/transition")
	}
	var storedID, storedDigest []byte
	if err := pool.Raw().QueryRow(ctx, `SELECT canonical_event_id,canonical_event_digest FROM session_store.family_revocations WHERE tenant_id=$1 AND command_id=$2`, string(spec.TenantID), mustCommandBytes(t, spec.CommandID)).Scan(&storedID, &storedDigest); err != nil {
		t.Fatal(err)
	}
	wire, _ := event.MarshalBinary()
	digest := sha256.Sum256(wire)
	if len(storedID) != 16 || string(storedDigest) != string(digest[:]) {
		t.Fatal("same-Work event digest not captured")
	}
	stored, err := guard.owned.native.Get(ctx, original.TenantID, original.SessionID)
	if err != nil || !stored.FamilyRevoked || stored.CurrentFamilyVersion != 2 {
		t.Fatal("native family tombstone/version missing", err)
	}
	beforeRecord, _, _ := encodeRecord(f.snapshot)
	afterRecord, _, _ := encodeRecord(stored.Session)
	if string(beforeRecord) != string(afterRecord) {
		t.Fatal("family revoke rewrote original session snapshot or lifetime")
	}
	if repeated, err := newGuard(guardConfig).CheckReplay(ctx, f.input); err != nil || !reflect.DeepEqual(repeated, result) {
		t.Fatal("exact native family retry changed original receipt", err)
	}
	changed := f.input
	changed.LifecycleEventID, _ = identity.NewLifecycleEventID()
	if got, err := guard.CheckReplay(ctx, changed); err == nil || got.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("changed event reused original command")
	}
	q, caller := familyReplayRecoveryScope(result.Binding, config.PolicyVersion)
	if got, err := newGuard(guardConfig).RecoverReplayCommand(ctx, q, caller); err != nil || !reflect.DeepEqual(got, result) {
		t.Fatal("native family restart recovery changed receipt", err)
	}
	expiredConfig := guardConfig
	expiredConfig.Execution.Clock = issueTestClock{now: f.expires}
	if got, err := newGuard(expiredConfig).CheckReplay(ctx, f.input); err != nil || got.Binding.CommandID != "" {
		t.Fatal("historical family event renewed original source expiry", err)
	}
	worker := consumer()
	if got, err := worker.Status(ctx, event); err != nil || got != (CanonicalSessionCacheProgress{MutationVersion: 2}) {
		t.Fatal("exact pending family status", got, err)
	}
	foreign := spec
	foreign.EventID, _ = identity.NewLifecycleEventID()
	foreignEvent, _ := identity.NewLifecycleEnvelopeV1(foreign)
	if got, err := worker.Invalidate(ctx, foreignEvent); err == nil || got != (CanonicalSessionCacheProgress{}) || effect.count() != 0 {
		t.Fatal("changed family event reached cache", got, err)
	}
	effect.err = errors.New("fixture cache unavailable")
	if got, err := worker.Invalidate(ctx, event); err == nil || got != (CanonicalSessionCacheProgress{}) {
		t.Fatal("failed family cache effect confirmed", got, err)
	}
	effect.err = nil
	// The pending row is now bound to projection 0x51. A consumer of another
	// projection, or one whose live cache projection moved, must still refuse
	// it before any cache effect.
	calls := effect.count()
	effect.projection = [32]byte{0x52}
	if got, err := consumer().Invalidate(ctx, event); err == nil || got != (CanonicalSessionCacheProgress{}) || effect.count() != calls {
		t.Fatal("pending family event confirmed under a changed projection", got, err)
	}
	if got, err := worker.Invalidate(ctx, event); err == nil || got != (CanonicalSessionCacheProgress{}) || effect.count() != calls {
		t.Fatal("pending family event ignored a moved live projection", got, err)
	}
	effect.projection = [32]byte{0x51}
	if _, err := pool.Raw().Exec(ctx, `CREATE FUNCTION public.reject_family_cache_confirmation() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN IF NEW.cache_confirmed_at IS NOT NULL THEN RAISE EXCEPTION 'fixture rejection';END IF;RETURN NEW;END$$;CREATE CONSTRAINT TRIGGER reject_family_cache_confirmation AFTER UPDATE ON session_store.family_revocations DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.reject_family_cache_confirmation()`); err != nil {
		t.Fatal(err)
	}
	if got, err := worker.Invalidate(ctx, event); !errors.Is(err, ErrCanonicalSessionCacheOutcomeUnknown) || got != (CanonicalSessionCacheProgress{}) {
		t.Fatal("unknown family confirmation exposed progress", got, err)
	}
	if _, err := pool.Raw().Exec(ctx, `DROP TRIGGER reject_family_cache_confirmation ON session_store.family_revocations;DROP FUNCTION public.reject_family_cache_confirmation()`); err != nil {
		t.Fatal(err)
	}
	if got, err := worker.Status(ctx, event); err != nil || got.CheckpointVersion != 0 || got.MutationVersion != 2 {
		t.Fatal("failed confirmation did not remain pending", got, err)
	}
	want := CanonicalSessionCacheProgress{CheckpointVersion: 1, MutationVersion: 2}
	if got, err := worker.Invalidate(ctx, event); err != nil || got != want {
		t.Fatal("exact family confirmation retry", got, err)
	}
	calls = effect.count()
	if got, err := consumer().Invalidate(ctx, event); err != nil || got != want || effect.count() != calls {
		t.Fatal("reconstructed confirmed family delivery repeated cache effect", got, err)
	}
	if got, err := consumer().Status(ctx, event); err != nil || got != want {
		t.Fatal("historical family confirmation lost", got, err)
	}
	// After a projection change, a confirmed duplicate is still a no-op that
	// returns history, both for a reconstructed consumer and a live one.
	effect.projection = [32]byte{0x53}
	if got, err := consumer().Invalidate(ctx, event); err != nil || got != want || effect.count() != calls {
		t.Fatal("confirmed family duplicate failed after a projection change", got, err)
	}
	if got, err := worker.Invalidate(ctx, event); err != nil || got != want || effect.count() != calls {
		t.Fatal("confirmed family duplicate failed after a live projection change", got, err)
	}
	if got, err := consumer().Status(ctx, event); err != nil || got != want {
		t.Fatal("confirmed family history unreadable after a projection change", got, err)
	}
	effect.projection = [32]byte{0x51}
	assertActive(f, false)
	t.Run("bounded family checkpoint queries", func(t *testing.T) { testCanonicalFamilyQueryBounds(t, ctx, pool) })
}
