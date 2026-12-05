//go:build integration

package reference_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"reflect"
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestReferencePostgresUserAnonymizationRotationSnapshots(t *testing.T) {
	for _, held := range []bool{true, false} {
		name := "unheld"
		if held {
			name = "held"
		}
		t.Run(name, func(t *testing.T) {
			if !held && runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
				t.Skip("the existing never-held admission fixture requires local archive erasure")
			}
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
				postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
				userAnonymization: true, anonymizeRotationSnapshots: true, privacyArchiveHolds: !held, privacyArchiveErasure: !held,
			}, true)
		})
	}
}

func installReferenceUserAnonymizationRotationSnapshotIndexes(t *testing.T, ctx context.Context, stores reference.StoreSet, features reference.FeatureSet, pool *database.Pool, sessionSchema string) {
	t.Helper()
	request := reference.ReferenceMigrationCheckRequest{Modules: []reference.ModuleID{"identity/session/postgres"}}
	check, err := stores.ReferenceMigrationCheck(ctx, request)
	if err != nil || len(check.Statuses) != 1 || check.Statuses[0].Compatibility != reference.MigrationRequired {
		t.Fatal("transactional disposition must leave both native rotation indexes pending", err)
	}
	if err := features.Initialize(ctx); err == nil {
		t.Fatal("selected rotation-snapshot worker initialized without its native indexes")
	}
	source, err := stores.UserAnonymizationRotationSnapshotMigrationSource()
	if err != nil {
		t.Fatal(err)
	}
	history, err := source.Load(ctx)
	if err != nil || len(history) != 2 {
		t.Fatal("rotation snapshot history must expose exactly two concurrent indexes", err)
	}
	for i, step := range history {
		if step.Version() != migrations.Version(i+1) || step.TransactionMode() != migrations.TransactionModeNone {
			t.Fatal("native rotation indexes entered or changed the transactional migration plan")
		}
	}
	db := stdlib.OpenDBFromPool(pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	backend, err = backend.ForNamespace(reference.UserAnonymizationRotationSnapshotMigrationNamespace)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(source, backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("apply the real concurrent subject and unique predecessor indexes", err)
	}
	check, err = stores.ReferenceMigrationCheck(ctx, request)
	if err != nil || len(check.Statuses) != 1 || check.Statuses[0].Compatibility != reference.MigrationCompatible {
		t.Fatal("native rotation indexes did not satisfy selected session readiness", err)
	}
	schema := pgx.Identifier{sessionSchema}.Sanitize()
	for _, index := range []string{"session_rotations_subject_order", "retired_tokens_rotation_command"} {
		func() {
			if _, err := pool.Raw().Exec(ctx, `ALTER INDEX `+schema+`.`+index+` RENAME TO displaced_rotation_snapshot_index`); err != nil {
				t.Fatal("displace only the disposable fixture's selected physical index", err)
			}
			defer func() {
				restore, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
				defer cancel()
				if _, err := pool.Raw().Exec(restore, `ALTER INDEX `+schema+`.displaced_rotation_snapshot_index RENAME TO `+index); err != nil {
					t.Error("restore only the disposable fixture's selected physical index", err)
				}
			}()
			if err := features.Initialize(ctx); err == nil {
				t.Fatal("applied migration history masked a missing physical rotation index", index)
			}
		}()
	}
}

type referenceAnonymizationRotationSnapshotPolicy struct{}

func (referenceAnonymizationRotationSnapshotPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	r := c.Request
	if r.Tenant == otpTenant && c.PolicyRevision == 9 && r.Resource.Type == "identity.user" {
		selfRotation := r.Subject.Kind == authorization.SubjectUser && string(r.Resource.ID) == string(r.Subject.ID) && r.Action == authorization.Action(session.RotateOperation().OperationID)
		protectiveReplay := r.Subject.Kind == authorization.SubjectServiceAccount && r.Subject.ID == "session-replay-worker" && r.Action == authorization.Action(session.RevokeFamilyOperation().OperationID)
		if selfRotation || protectiveReplay {
			return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
		}
	}
	return (referenceRegistrationPolicy{}).Decide(ctx, c)
}

type referenceOriginalRotationSnapshot struct {
	executor    *sessionpg.RotationExecutor
	request     session.RotationRequest
	recovery    session.RotationExecution
	predecessor session.Token
	source      session.SessionSpec
}

type referenceAnonymizationRotationSnapshots struct {
	schema                       string
	target, survivor             identity.UserID
	targetBefore, survivorBefore string
	originals                    map[identity.UserID][]referenceOriginalRotationSnapshot
}

func newReferenceAnonymizationRotationSnapshots(t *testing.T, c reference.StoreConfiguration) referenceAnonymizationRotationSnapshots {
	t.Helper()
	if !c.Session.RotationHistory || !c.Session.RotationSnapshotAnonymizationHistory || c.HTTPSession.Refresh != nil || c.UserAnonymization.EnableUpdateSnapshotSweep {
		t.Fatal("rotation cleanup requires retained native rotation history without HTTP refresh or update cleanup")
	}
	return referenceAnonymizationRotationSnapshots{
		schema: pgx.Identifier{c.Session.Native.Execution.Repository.Schema}.Sanitize(), originals: make(map[identity.UserID][]referenceOriginalRotationSnapshot),
	}
}

func (fixture referenceAnonymizationRotationSnapshots) commit(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, user identity.UserID, sessionID string, token session.Token) {
	t.Helper()
	execution := c.Session.Native.Execution
	execution.Coordinator.FinalAuthentication = nil
	validation := c.Session.Native.Validation
	validation.Clock = execution.Clock
	reader, err := sessionpg.NewSessionService(f.pool, sessionpg.SessionServiceConfig{
		Repository: execution.Repository, Profile: sessionpg.IdentifierAdmissionConfig(execution.Profile), Validation: validation,
	})
	if err != nil {
		t.Fatal(err)
	}
	executor, err := sessionpg.NewRotationExecutor(f.pool, sessionpg.RotationExecutorConfig{Execution: execution, Sessions: reader})
	if err != nil {
		t.Fatal(err)
	}
	owner, err := session.NewSessionRotatorWithCSRF(reader, executor, session.RotationConfig{
		PolicyID: execution.PolicyID, PolicyVersion: execution.PolicyVersion, MaximumDuration: 2 * time.Second,
		LookupKey: c.PasswordSignin.Native.Issuance.LookupKey, TokenSize: 32, Cookie: c.Session.Native.Cookie,
	}, c.PasswordSignin.Native.CSRFKey)
	if err != nil {
		t.Fatal(err)
	}
	for pass := range 2 {
		predecessor := token
		credential, err := session.NewCredential(session.CredentialCookie, predecessor)
		if err != nil {
			t.Fatal(err)
		}
		input := session.GetRequest{TenantID: otpTenant, Credential: credential}
		caller, err := reader.Get(ctx, input)
		if err != nil || !caller.Authenticated {
			t.Fatal("authenticate the genuine pre-enrollment session", err)
		}
		source, err := caller.Session.Bindings()
		if err != nil || source.UserID != user || source.SessionID != sessionID {
			t.Fatal("native rotation selected another original user or session", err)
		}
		fixture.makeEligible(t, ctx, f, source, pass == 0)
		caller, err = reader.Get(ctx, input)
		if err != nil || !caller.Authenticated || !caller.NeedsRefresh {
			t.Fatal("the genuine original session did not become natively refresh-eligible", err)
		}
		source, err = caller.Session.Bindings()
		if err != nil {
			t.Fatal(err)
		}
		id, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		prepared, err := owner.Prepare(caller, id, "m37-original-rotation")
		if err != nil {
			t.Fatal(err)
		}
		request, ok := prepared.Request()
		if !ok {
			t.Fatal("native preparation lost original rotation custody")
		}
		committed, err := owner.Rotate(ctx, prepared)
		if err != nil || committed.CommitOutcome != identity.CommitOutcomeCommitted || committed.CommandID != id || committed.Replayed || committed.Transport != session.CredentialCookie {
			t.Fatal("commit genuine native cookie rotation before factor enrollment", err)
		}
		token = committed.Token
		recovery, err := executor.RecoverRotation(ctx, request)
		if err != nil || !recovery.Replayed || recovery.Receipt.Outcome != identity.CommitOutcomeCommitted || recovery.Receipt.Binding.CommandID != id || recovery.Session == (session.Session{}) {
			t.Fatal("retain the exact original native committed rotation receipt", err)
		}
		fixture.originals[user] = append(fixture.originals[user], referenceOriginalRotationSnapshot{executor, request, recovery, predecessor, source})
	}
}

func (fixture referenceAnonymizationRotationSnapshots) makeEligible(t *testing.T, ctx context.Context, f liveStores, source session.SessionSpec, first bool) {
	t.Helper()
	// Like testNativeSessionRotation, age only an already-issued fixture's
	// timeline. RefreshAfter has a one-minute minimum; credentials and native
	// authentication remain genuine, while this acceptance journey stays bounded.
	issued, activity := source.IssuedAt, source.LastActivityAt.Add(-2*time.Minute)
	authentication := source.Authentication
	if first {
		issued = issued.Add(-5 * time.Minute)
		authentication.Proof.IssuedAt = authentication.Proof.IssuedAt.Add(-5 * time.Minute)
		authentication.Proof.ExpiresAt = authentication.Proof.ExpiresAt.Add(-5 * time.Minute)
	}
	proof, err := json.Marshal(authentication)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := source.Remember.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	expires := issued.Add(policy.AbsoluteTTL)
	if idle := activity.Add(policy.IdleTTL); idle.Before(expires) {
		expires = idle
	}
	tag, err := f.pool.Raw().Exec(ctx, `UPDATE `+fixture.schema+`.sessions SET record=jsonb_set(jsonb_set(jsonb_set(record,'{IssuedAt}',to_jsonb($3::text)),'{LastActivityAt}',to_jsonb($4::text)),'{Authentication}',$5::jsonb),expires_at=$6 WHERE tenant_id=$1 AND session_id=$2`, otpTenant, source.SessionID, issued.UTC().Format(time.RFC3339Nano), activity.UTC().Format(time.RFC3339Nano), string(proof), expires.UTC().Format("2006-01-02T15:04:05.000000000Z"))
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("age only the genuine pre-enrollment fixture session", err)
	}
	if first {
		tag, err := f.pool.Raw().Exec(ctx, `UPDATE `+fixture.schema+`.families SET issued_at=$3 WHERE tenant_id=$1 AND family_id=$2`, otpTenant, source.FamilyID, issued.UTC().Format("2006-01-02T15:04:05.000000000Z"))
		if err != nil || tag.RowsAffected() != 1 {
			t.Fatal("keep the genuine fixture family's original issuance consistent", err)
		}
	}
}

func (fixture referenceAnonymizationRotationSnapshots) history(t *testing.T, ctx context.Context, f liveStores, user identity.UserID) string {
	t.Helper()
	var rows string
	if err := f.pool.Raw().QueryRow(ctx, "SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY command_id),'[]'::jsonb)::text FROM "+fixture.schema+`.session_rotations r WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(user)).Scan(&rows); err != nil {
		t.Fatal("observe the original user's complete rotation history", err)
	}
	return rows
}

func (fixture *referenceAnonymizationRotationSnapshots) freeze(t *testing.T, ctx context.Context, f liveStores, target, survivor identity.UserID) {
	t.Helper()
	fixture.target, fixture.survivor = target, survivor
	for _, user := range []identity.UserID{target, survivor} {
		var intact int
		if err := f.pool.Raw().QueryRow(ctx, "SELECT count(*) FROM "+fixture.schema+`.session_rotations WHERE tenant_id=$1 AND user_id=$2 AND source_record IS NOT NULL AND successor_record IS NOT NULL AND disposal_cascade_id IS NULL AND disposal_generation IS NULL AND source_family_version IS NULL`, otpTenant, string(user)).Scan(&intact); err != nil || intact != 2 || len(fixture.originals[user]) != 2 {
			t.Fatal("fixture requires two genuinely committed intact rotation pairs per original user", err)
		}
	}
	fixture.targetBefore = fixture.history(t, ctx, f, target)
	fixture.survivorBefore = fixture.history(t, ctx, f, survivor)
}

func proveReferenceUserAnonymizationRotationSnapshots(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, c reference.StoreConfiguration, fixture referenceAnonymizationRotationSnapshots, admitted identity.CommandResult) {
	t.Helper()
	worker, err := features.UserAnonymizationRotationSnapshots()
	if err != nil || worker == nil || admitted.UserAnonymize == nil || admitted.Binding.UserID != fixture.target {
		t.Fatal("selected rotation-snapshot worker or original admitted target unavailable", err)
	}
	if fixture.history(t, ctx, f, fixture.target) != fixture.targetBefore || fixture.history(t, ctx, f, fixture.survivor) != fixture.survivorBefore {
		t.Fatal("keyed anonymization admission changed original historical rotation pairs")
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID,
		CascadeID: admitted.UserAnonymize.CascadeID, Generation: admitted.UserAnonymize.Generation}
	retained := func() string {
		t.Helper()
		var state string
		err := f.pool.Raw().QueryRow(ctx, `SELECT jsonb_build_object(
 'rotations',(SELECT jsonb_agg(to_jsonb(r)-'source_record'-'successor_record'-'disposal_cascade_id'-'disposal_generation'-'source_family_version' ORDER BY command_id) FROM `+fixture.schema+`.session_rotations r WHERE tenant_id=$1),
 'retired',(SELECT jsonb_agg(to_jsonb(r) ORDER BY command_id) FROM `+fixture.schema+`.retired_tokens r WHERE tenant_id=$1),
 'claims',(SELECT jsonb_agg(to_jsonb(r) ORDER BY digest_version,digest) FROM `+fixture.schema+`.token_claims r WHERE tenant_id=$1),
 'sessions',(SELECT jsonb_agg(to_jsonb(s) ORDER BY session_id) FROM `+fixture.schema+`.sessions s WHERE tenant_id=$1),
 'families',(SELECT jsonb_agg(to_jsonb(s) ORDER BY family_id) FROM `+fixture.schema+`.families s WHERE tenant_id=$1),
 'users',(SELECT jsonb_agg(to_jsonb(u) ORDER BY user_id) FROM identity.users u WHERE tenant_id=$1),
 'commands',(SELECT jsonb_agg(to_jsonb(c) ORDER BY purpose,command_id) FROM identity.commands c WHERE tenant_id=$1),
 'cascades',(SELECT jsonb_agg(to_jsonb(c) ORDER BY cascade_id,generation) FROM identity.user_anonymize_cascades c WHERE tenant_id=$1),
 'consumers',(SELECT jsonb_agg(to_jsonb(c) ORDER BY cascade_id,generation,ordinal) FROM identity.user_anonymize_consumers c WHERE tenant_id=$1))::text`, otpTenant).Scan(&state)
		if err != nil {
			t.Fatal("observe original digests, lineage, receipts, live state and pending lifecycle", err)
		}
		return state
	}
	before := retained()
	wrong, stale := scope, scope
	wrong.UserID = fixture.survivor
	stale.Generation++
	for _, rejected := range []kernel.UserAnonymizeCascadeScope{wrong, stale} {
		if got, err := worker.Sweep(ctx, rejected, 1); err == nil || got != (sessionpg.SessionRotationSnapshotSweepResult{}) {
			t.Fatal("unadmitted subject or generation reached historical rotation snapshots", err)
		}
	}
	if fixture.history(t, ctx, f, fixture.target) != fixture.targetBefore || retained() != before {
		t.Fatal("rejected scope changed original snapshots or retained evidence")
	}
	if admitted.UserAnonymize.LegalHold {
		if got, err := worker.Sweep(ctx, scope, 1); err != nil || got != (sessionpg.SessionRotationSnapshotSweepResult{State: sessionpg.SessionRotationSnapshotsRetainedUnderHold}) {
			t.Fatal("actually held admitted subject did not preserve rotation snapshots", err)
		}
		if fixture.history(t, ctx, f, fixture.target) != fixture.targetBefore {
			t.Fatal("held snapshot sweep changed the original rotation history")
		}
	} else {
		for pass, want := range []sessionpg.SessionRotationSnapshotSweepResult{
			{Removed: 1, State: sessionpg.SessionRotationSnapshotsRemaining},
			{Removed: 1, State: sessionpg.SessionRotationSnapshotsDrained},
			{State: sessionpg.SessionRotationSnapshotsDrained},
		} {
			if got, err := worker.Sweep(ctx, scope, 1); err != nil || got != want {
				t.Fatal("bounded rotation sweep did not drain exactly the original committed pairs", pass, err)
			}
			var intact, disposed int
			if err := f.pool.Raw().QueryRow(ctx, "SELECT count(*) FILTER(WHERE source_record IS NOT NULL AND successor_record IS NOT NULL AND disposal_cascade_id IS NULL AND disposal_generation IS NULL AND source_family_version IS NULL), count(*) FILTER(WHERE source_record IS NULL AND successor_record IS NULL AND disposal_cascade_id=$3 AND disposal_generation=$4 AND source_family_version IS NOT NULL) FROM "+fixture.schema+`.session_rotations WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(scope.UserID), string(scope.CascadeID), scope.Generation).Scan(&intact, &disposed); err != nil || intact != max(0, 1-pass) || disposed != min(2, pass+1) {
				t.Fatal("sweep did not dispose whole pairs with original cascade and family authority", pass, err)
			}
			if retained() != before {
				t.Fatal("rotation disposal changed retained digests, lineage, receipts, live state or pending lifecycle", pass)
			}
		}
		for _, original := range fixture.originals[fixture.target] {
			key, err := base64.RawURLEncoding.Strict().DecodeString(string(original.recovery.Receipt.Binding.CommandID))
			if err != nil {
				t.Fatal(err)
			}
			vector, err := original.source.Authority.Bindings()
			if err != nil {
				t.Fatal(err)
			}
			var exactFamilyVersion bool
			if err := f.pool.Raw().QueryRow(ctx, `SELECT source_family_version=$3::text::numeric FROM `+fixture.schema+`.session_rotations WHERE tenant_id=$1 AND command_id=$2`, otpTenant, key, strconv.FormatUint(vector.SessionFamily.Version, 10)).Scan(&exactFamilyVersion); err != nil || !exactFamilyVersion {
				t.Fatal("disposed original rotation lost its exact source family authority", err)
			}
		}
	}
	assertRecoveries := func() {
		t.Helper()
		for _, user := range []identity.UserID{fixture.target, fixture.survivor} {
			for _, original := range fixture.originals[user] {
				got, err := original.executor.RecoverRotation(ctx, original.request)
				if err != nil || !got.Replayed || !reflect.DeepEqual(got.Receipt, original.recovery.Receipt) {
					t.Fatal("snapshot cleanup changed an exact original committed rotation receipt", err)
				}
				if user == fixture.target && !admitted.UserAnonymize.LegalHold {
					if got.Session != (session.Session{}) {
						t.Fatal("disposed original rotation disclosed historical session metadata")
					}
				} else if !reflect.DeepEqual(got.Session, original.recovery.Session) {
					t.Fatal("held or unrelated original rotation lost its retained session metadata")
				}
			}
		}
	}
	assertRecoveries()
	if fixture.history(t, ctx, f, fixture.survivor) != fixture.survivorBefore || retained() != before {
		t.Fatal("snapshot cleanup or recovery changed unrelated history, retained evidence or pending lifecycle")
	}
	original := fixture.originals[fixture.target][0]
	execution := c.Session.Native.Execution
	execution.Coordinator.FinalAuthentication = nil
	guard, err := sessionpg.NewFamilyReplayGuard(f.pool, sessionpg.FamilyReplayGuardConfig{Execution: execution, LookupKeys: c.Session.Native.Validation.LookupKeys, ActorID: "session-replay-worker"})
	if err != nil {
		t.Fatal(err)
	}
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	input := sessionpg.FamilyReplayInput{TenantID: scope.TenantID, Token: original.predecessor, CommandID: id, CorrelationID: "m37-original-retired-predecessor"}
	vector, err := original.source.Authority.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	revoked, err := guard.CheckReplay(ctx, input)
	if err != nil || revoked.Outcome != identity.CommitOutcomeCommitted || revoked.Binding.RecordID != original.source.FamilyID || revoked.Feature == nil || revoked.Feature.BeforeVersion != vector.SessionFamily.Version || revoked.Feature.AfterVersion != vector.SessionFamily.Version+1 {
		t.Fatal("original issued predecessor lost ordinary protective family revocation after cleanup", err)
	}
	if repeated, err := guard.CheckReplay(ctx, input); err != nil || !reflect.DeepEqual(repeated, revoked) {
		t.Fatal("original retired predecessor repeated protective effects or changed its receipt", err)
	}
	key, err := base64.RawURLEncoding.Strict().DecodeString(string(id))
	if err != nil {
		t.Fatal(err)
	}
	var audits, events, revocations, families int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM audit.identity_command_bindings WHERE command_id=$1),
 (SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=$1),
 (SELECT count(*) FROM `+fixture.schema+`.family_revocations WHERE command_id=$1),
 (SELECT count(*) FROM `+fixture.schema+`.families WHERE tenant_id=$2 AND family_id=$3 AND state='revoked' AND version=$4)`, key, otpTenant, original.source.FamilyID, vector.SessionFamily.Version+1).Scan(&audits, &events, &revocations, &families); err != nil || audits != 1 || events != 1 || revocations != 1 || families != 1 {
		t.Fatal("original retired predecessor protection was not atomic and idempotent", err)
	}
	assertRecoveries()
	if fixture.history(t, ctx, f, fixture.survivor) != fixture.survivorBefore {
		t.Fatal("protective revocation changed the unrelated subject's rotation history")
	}
}
