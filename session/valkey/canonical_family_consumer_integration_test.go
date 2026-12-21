//go:build integration

package sessionvalkey_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
	"time"

	authentication "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	goclock "github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	native "github.com/faustbrian/go-identity/session/postgres"
	cache "github.com/faustbrian/go-identity/session/valkey"
	migrations "github.com/faustbrian/go-migrations/v3"
)

type canonicalCacheFamily struct {
	requests [2]session.GetRequest
	records  [2]session.Session
	guard    *native.FamilyReplayGuard
	input    native.FamilyReplayInput
}

// Match the existing trusted-storage fixture's closed schema. This creates
// data only; the real primary reader, rotation and guard establish admission.
func canonicalFamilyFixtureRecord(t *testing.T, record session.Session) ([]byte, time.Time) {
	t.Helper()
	spec, err := record.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	lifetime, err := record.Lifetime(spec.LastActivityAt)
	if err != nil {
		t.Fatal(err)
	}
	remember, _ := spec.Remember.Bindings()
	authority, _ := spec.Authority.Bindings()
	payload, err := json.Marshal(struct {
		Schema                   uint32
		SessionID, FamilyID      string
		TenantID                 identity.TenantID
		UserID                   identity.UserID
		Audience                 string
		Version, FamilyVersion   uint64
		Remember                 session.RememberPolicySpec
		Authority                session.AuthoritySnapshotSpec
		Lookup                   session.TokenDigest
		Authentication           session.AuthenticationMetadata
		IssuedAt, LastActivityAt time.Time
	}{1, spec.SessionID, spec.FamilyID, spec.TenantID, spec.UserID, spec.Audience, spec.Version, spec.FamilyVersion, remember, authority, spec.Lookup, spec.Authentication, spec.IssuedAt, spec.LastActivityAt})
	if err != nil {
		t.Fatal(err)
	}
	return payload, lifetime.ExpiresAt
}

func newCanonicalCacheFamily(t *testing.T, ctx context.Context, f *canonicalCacheNative) canonicalCacheFamily {
	t.Helper()
	var result canonicalCacheFamily
	familyID, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	issued := now.Add(-5 * time.Minute)
	if _, err := f.pool.Raw().Exec(ctx, `INSERT INTO session_store.families(tenant_id,family_id,user_id,version,state,issued_at) VALUES($1,$2,$3,1,'active',$4)`, string(f.tenant), string(familyID), string(f.user), issued.Format("2006-01-02T15:04:05.000000000Z")); err != nil {
		t.Fatal(err)
	}
	remember, err := session.ResolveRememberPolicy(session.BrowserSession, session.LifetimeConfig{Default: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: 30 * time.Minute, RefreshAfter: time.Minute, FreshFor: 15 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	keys, err := kernel.KernelAuthorityKeys(kernel.DirectoryAuthorityQuery{GlobalAuthorityID: f.profile.GlobalAuthorityID, TenantID: f.tenant}, f.user)
	if err != nil {
		t.Fatal(err)
	}
	var retired session.Token
	for i := range result.requests {
		sessionID, err := identity.NewSubjectID()
		if err != nil {
			t.Fatal(err)
		}
		token, err := session.NewToken(32)
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			retired = token
		}
		credential, err := session.NewCredential(session.CredentialBearer, token)
		if err != nil {
			t.Fatal(err)
		}
		lookup, err := credential.Digest(f.lookup, string(f.tenant))
		if err != nil {
			t.Fatal(err)
		}
		scope, err := native.SessionAuthorityKeys(f.tenant, f.user, string(familyID), string(sessionID))
		if err != nil {
			t.Fatal(err)
		}
		binding := func(key string) session.AuthorityBinding { return session.AuthorityBinding{ScopeKey: key, Version: 1} }
		vector, err := session.NewAuthoritySnapshot(session.AuthoritySnapshotSpec{Global: binding(keys.Global), Tenant: binding(keys.Tenant), User: binding(keys.User), Identifier: binding(keys.Identifier), Credential: binding(keys.Credential), SessionFamily: binding(scope.Family), Session: binding(scope.Session), Authorization: binding(f.policyKey)})
		if err != nil {
			t.Fatal(err)
		}
		auth := session.AuthenticationMetadata{Kind: session.AuthenticationVerified, Proof: authentication.Proof{ID: "abcdefghijklmnopqrstuv", Tenant: string(f.tenant), Subject: string(f.user), Method: "password", Assurance: authentication.AssuranceSingleFactor, Purpose: "session-issue", Audience: "service-a", IssuedAt: issued.Add(-time.Minute), ExpiresAt: issued.Add(time.Minute)}, ProofVersion: 1, CredentialID: "password", CredentialVersion: 1}
		record, err := session.NewSession(session.SessionSpec{SessionID: string(sessionID), FamilyID: string(familyID), TenantID: f.tenant, UserID: f.user, Audience: "service-a", Version: 1, FamilyVersion: 1, Remember: remember, Authority: vector, Lookup: lookup, Authentication: auth, IssuedAt: issued, LastActivityAt: issued})
		if err != nil {
			t.Fatal(err)
		}
		payload, expiry := canonicalFamilyFixtureRecord(t, record)
		if _, err := f.pool.Raw().Exec(ctx, `INSERT INTO session_store.sessions(tenant_id,session_id,user_id,family_id,version,family_version,state,digest_version,digest,expires_at,record) VALUES($1,$2,$3,$4,1,1,'active',1,$5,$6,$7::jsonb)`, string(f.tenant), string(sessionID), string(f.user), string(familyID), lookup.Sum[:], expiry.Format("2006-01-02T15:04:05.000000000Z"), payload); err != nil {
			t.Fatal(err)
		}
		result.requests[i] = session.GetRequest{TenantID: f.tenant, Credential: credential}
		observed, err := f.primary.Get(ctx, result.requests[i])
		if err != nil || !observed.Authenticated {
			t.Fatal("genuine native family member admission", err)
		}
		result.records[i] = observed.Session
	}
	caller, err := f.primary.Get(ctx, result.requests[0])
	if err != nil || !caller.Authenticated {
		t.Fatal("original family rotation caller", err)
	}
	old, _ := caller.Session.Bindings()
	next := old
	next.Version++
	// The native rotation intent bounds this original caller deadline against
	// successor activity; capture activity after admission, not before DB setup.
	next.LastActivityAt = time.Now().UTC().Truncate(time.Microsecond)
	nextToken, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	next.Lookup, err = nextToken.Digest(f.lookup, string(f.tenant))
	if err != nil {
		t.Fatal(err)
	}
	vector, _ := next.Authority.Bindings()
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
	op := session.RotateOperation()
	binding := identity.CommandBinding{CommandID: rotationID, TenantID: f.tenant, UserID: f.user, ActorID: identity.ActorID(f.user), ActorKind: authorization.SubjectUser, RecordID: old.SessionID, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: "cache-policy", PolicyVersion: 1, CorrelationID: string(rotationID)}
	command, err := session.NewRotateCommand(binding, caller.Session, successor)
	if err != nil {
		t.Fatal(err)
	}
	request, err := f.primary.PrepareRotation(caller, command)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := native.MapRotationRequest(request); err != nil {
		t.Fatal("original family rotation intent", err)
	}
	execution := native.IssueExecutorConfig{Repository: native.Config{Schema: "session_store", MaximumDuration: time.Second}, Profile: f.profile, Coordinator: kernel.CoordinatorConfig{MaximumDuration: 2 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}}, Authorization: canonicalCachePolicy{}, Clock: goclock.System{}, PolicyID: "cache-policy", PolicyVersion: 1, AuditRetentionVersion: 1}
	rotator, err := native.NewRotationExecutor(f.pool, native.RotationExecutorConfig{Execution: execution, Sessions: f.primary})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := rotator.ExecuteRotation(ctx, request); err != nil || got.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("genuine original token retirement", err)
	}
	nextCredential, err := session.NewCredential(session.CredentialBearer, nextToken)
	if err != nil {
		t.Fatal(err)
	}
	result.requests[0] = session.GetRequest{TenantID: f.tenant, Credential: nextCredential}
	result.records[0] = successor
	result.guard, err = native.NewFamilyReplayGuard(f.pool, native.FamilyReplayGuardConfig{Execution: execution, LookupKeys: []session.DigestKey{f.lookup}, ActorID: "BAQEBAQEBAQEBAQEBAQEBA", CanonicalLifecycle: true, CanonicalCacheCheckpoint: true})
	if err != nil {
		t.Fatal(err)
	}
	commandID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	event, err := identity.NewLifecycleEventID()
	if err != nil {
		t.Fatal(err)
	}
	result.input = native.FamilyReplayInput{TenantID: f.tenant, Token: retired, CommandID: commandID, CorrelationID: string(commandID), LifecycleEventID: event}
	return result
}

func testNativeTLSCanonicalFamilyConsumer(t *testing.T, ctx context.Context, f *canonicalCacheNative, configuration cache.Config) {
	t.Helper()
	for _, source := range []migrations.Source{
		native.RotationMigrationSource{Schema: "session_store", Version: 27},
		native.CanonicalFamilyCacheMigrationSource{Schema: "session_store", Version: 28, ValidationVersion: 29},
	} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, migration := range history {
			tx, err := f.pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(ctx, migration.UpSQL()); err != nil {
				_ = tx.Rollback(ctx)
				t.Fatal("official family/rotation history", err)
			}
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
		}
	}
	selected, err := cache.New(ctx, configuration, f.codec, goclock.System{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(selected.Close)
	consumer, err := native.NewCanonicalFamilyCacheInvalidator(f.pool, native.Config{Schema: "session_store", MaximumDuration: 2 * time.Second}, selected)
	if err != nil {
		t.Fatal(err)
	}
	family := newCanonicalCacheFamily(t, ctx, f)
	var positives [2]session.GetResult
	var stale [2]cache.Checkpoint
	for i, request := range family.requests {
		positives[i], err = selected.Get(ctx, request)
		if err != nil || !positives[i].Authenticated {
			t.Fatal("actual sibling positive admission", i, err)
		}
		stale[i], err = selected.Checkpoint(ctx, request)
		if err != nil {
			t.Fatal(err)
		}
	}
	otherRequest, _ := f.seed(t, ctx)
	otherPositive, err := selected.Get(ctx, otherRequest)
	if err != nil || !otherPositive.Authenticated {
		t.Fatal("unrelated family positive admission", err)
	}

	receipt, err := family.guard.CheckReplay(ctx, family.input)
	if err != nil || receipt.Outcome != identity.CommitOutcomeCommitted || receipt.Feature == nil || receipt.Feature.Operation != session.CanonicalRevokeFamilyOperation() {
		t.Fatal("guarded original family mutation", err)
	}
	command, err := base64.RawURLEncoding.DecodeString(string(receipt.Binding.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	var payload []byte
	if err := f.pool.Raw().QueryRow(ctx, `SELECT m.payload FROM public.outbox_messages m JOIN public.identity_outbox_bindings b ON b.effect_id=m.id WHERE b.command_id=$1`, command).Scan(&payload); err != nil {
		t.Fatal(err)
	}
	event, err := identity.ParseLifecycleEnvelopeV1(payload)
	if err != nil {
		t.Fatal("actual original family outbox event", err)
	}
	spec, err := family.records[0].Bindings()
	if err != nil {
		t.Fatal(err)
	}
	record := event.Record()
	if record.EventID != family.input.LifecycleEventID || record.CommandID != family.input.CommandID || record.TenantID != f.tenant || record.AggregateID != identity.SubjectID(spec.FamilyID) || record.AggregateVersion != 2 || record.SessionFamilyRevoked.BeforeVersion != 1 || record.Actor.Kind != authorization.SubjectServiceAccount || record.Actor.ID != "BAQEBAQEBAQEBAQEBAQEBA" {
		t.Fatal("original outbox changed family event identity, actor or transition")
	}
	for i, request := range family.requests {
		if result, err := f.primary.Get(ctx, request); err != nil || result.Authenticated {
			t.Fatal("primary failed to deny revoked sibling", i, err)
		}
	}
	assertWarmFamily := func(t *testing.T) {
		t.Helper()
		for i, request := range family.requests {
			result, err := selected.Get(ctx, request)
			if err != nil || !result.Authenticated || !result.ValidUntil().Equal(positives[i].ValidUntil()) {
				t.Fatal("family positive changed before valid invalidation", i, err)
			}
		}
	}
	assertUnrelated := func(t *testing.T) {
		t.Helper()
		result, err := selected.Get(ctx, otherRequest)
		if err != nil || !result.Authenticated || !result.ValidUntil().Equal(otherPositive.ValidUntil()) {
			t.Fatal("family invalidation changed unrelated existing admission or deadline", err)
		}
		if result, err := f.primary.Get(ctx, otherRequest); err != nil || !result.Authenticated {
			t.Fatal("family mutation changed unrelated primary authority", err)
		}
	}
	pending := native.CanonicalSessionCacheProgress{MutationVersion: 2}
	if got, err := consumer.Status(ctx, event); err != nil || got != pending {
		t.Fatal("original family capture did not remain pending", got, err)
	}
	assertWarmFamily(t)
	for name, change := range map[string]func(*identity.LifecycleEnvelopeSpecV1){
		"changed event":  func(s *identity.LifecycleEnvelopeSpecV1) { s.EventID, _ = identity.NewLifecycleEventID() },
		"changed wire":   func(s *identity.LifecycleEnvelopeSpecV1) { s.OccurredAtMicroseconds++ },
		"foreign tenant": func(s *identity.LifecycleEnvelopeSpecV1) { s.TenantID = "CQkJCQkJCQkJCQkJCQkJCQ" },
		"foreign family": func(s *identity.LifecycleEnvelopeSpecV1) { s.AggregateID = "CQkJCQkJCQkJCQkJCQkJCQ" },
		"version gap": func(s *identity.LifecycleEnvelopeSpecV1) {
			s.SessionFamilyRevoked.BeforeVersion++
			s.AggregateVersion++
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := event.Record()
			change(&s)
			altered, err := identity.NewLifecycleEnvelopeV1(s)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := consumer.Invalidate(ctx, altered); err == nil || got != (native.CanonicalSessionCacheProgress{}) {
				t.Fatal("conflicting family event returned progress", got, err)
			}
			assertWarmFamily(t)
			assertUnrelated(t)
		})
	}

	// The native confirmation transaction fails after real family invalidation.
	// Its pending journal must permit the same safe discard on exact retry.
	if _, err := f.pool.Raw().Exec(ctx, `CREATE FUNCTION session_store.canonical_family_cache_commit_fault() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.cache_confirmed_at IS NOT NULL THEN RAISE EXCEPTION 'fixture confirmation commit failure'; END IF; RETURN NEW; END $$;
CREATE CONSTRAINT TRIGGER canonical_family_cache_commit_fault AFTER UPDATE ON session_store.family_revocations DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION session_store.canonical_family_cache_commit_fault()`); err != nil {
		t.Fatal(err)
	}
	if got, err := consumer.Invalidate(ctx, event); !errors.Is(err, native.ErrCanonicalSessionCacheOutcomeUnknown) || got != (native.CanonicalSessionCacheProgress{}) {
		t.Fatal("unknown family confirmation returned progress", got, err)
	}
	if got, err := consumer.Status(ctx, event); err != nil || got != pending {
		t.Fatal("unknown family confirmation did not remain pending", got, err)
	}
	for i, request := range family.requests {
		if result, err := selected.Get(ctx, request); err != nil || result.Authenticated {
			t.Fatal("actual family invalidation retained sibling positive", i, err)
		}
		if filled, err := selected.Fill(ctx, stale[i], positives[i]); err != nil || filled {
			t.Fatal("family invalidation admitted stale sibling fill", i, err)
		}
	}
	assertUnrelated(t)
	if _, err := f.pool.Raw().Exec(ctx, `DROP TRIGGER canonical_family_cache_commit_fault ON session_store.family_revocations; DROP FUNCTION session_store.canonical_family_cache_commit_fault()`); err != nil {
		t.Fatal(err)
	}
	want := native.CanonicalSessionCacheProgress{CheckpointVersion: 1, MutationVersion: 2}
	if got, err := consumer.Invalidate(ctx, event); err != nil || got != want {
		t.Fatal("exact family retry failed to confirm", got, err)
	}
	assertUnrelated(t)

	// Capture after the real effects: the original cache conservatively fences
	// all in-flight tenant fills, but a confirmed duplicate must not fence again.
	otherCheckpoint, err := selected.Checkpoint(ctx, otherRequest)
	if err != nil {
		t.Fatal(err)
	}
	rebuilt, err := cache.New(ctx, configuration, f.codec, goclock.System{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(rebuilt.Close)
	restarted, err := native.NewCanonicalFamilyCacheInvalidator(f.pool, native.Config{Schema: "session_store", MaximumDuration: 2 * time.Second}, rebuilt)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := restarted.Invalidate(ctx, event); err != nil || got != want {
		t.Fatal("reconstructed family consumer lost confirmation", got, err)
	}
	if filled, err := selected.Fill(ctx, otherCheckpoint, otherPositive); err != nil || !filled {
		t.Fatal("confirmed family duplicate fenced unrelated in-flight fill", err)
	}
	assertUnrelated(t)

	control, err := newFixtureControl()
	if err != nil {
		t.Fatal(err)
	}
	defer control.Close()
	if err := control.Do(ctx, control.B().Flushdb().Build()).Error(); err != nil {
		t.Fatal("owned family cache eviction", err)
	}
	if got, err := restarted.Status(ctx, event); err != nil || got != want {
		t.Fatal("cache eviction lost durable family confirmation", got, err)
	}
	if got, err := restarted.Invalidate(ctx, event); err != nil || got != want {
		t.Fatal("cache eviction changed historical family confirmation", got, err)
	}
	for i, request := range family.requests {
		if result, err := rebuilt.Get(ctx, request); err != nil || result.Authenticated {
			t.Fatal("cache eviction restored revoked family authority", i, err)
		}
	}
	repository, err := native.NewRepository(f.pool, native.Config{Schema: "session_store", MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	for i, original := range family.records {
		spec, err := original.Bindings()
		if err != nil {
			t.Fatal(err)
		}
		stored, err := repository.Get(ctx, spec.TenantID, spec.SessionID)
		if err != nil || stored.Revoked || !stored.FamilyRevoked || stored.CurrentFamilyVersion != 2 {
			t.Fatal("family confirmation changed original native tombstone", i, err)
		}
		before, expiresBefore := canonicalFamilyFixtureRecord(t, original)
		after, expiresAfter := canonicalFamilyFixtureRecord(t, stored.Session)
		if string(before) != string(after) || !expiresBefore.Equal(expiresAfter) {
			t.Fatal("family consumer rewrote original sibling snapshot or expiry", i)
		}
	}
}
