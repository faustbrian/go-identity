//go:build integration

package reference_test

import (
	"context"
	"reflect"
	"runtime"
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

func TestReferencePostgresUserAnonymizationUpdateSnapshots(t *testing.T) {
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
				userAnonymization: true, anonymizeUpdateSnapshots: true, privacyArchiveHolds: !held, privacyArchiveErasure: !held,
			}, true)
		})
	}
}

func installReferenceUserAnonymizationUpdateSnapshotIndex(t *testing.T, ctx context.Context, stores reference.StoreSet, features reference.FeatureSet, pool *database.Pool, sessionSchema string) {
	t.Helper()
	request := reference.ReferenceMigrationCheckRequest{Modules: []reference.ModuleID{"identity/session/postgres"}}
	check, err := stores.ReferenceMigrationCheck(ctx, request)
	if err != nil || len(check.Statuses) != 1 || check.Statuses[0].Compatibility != reference.MigrationRequired {
		t.Fatal("transactional history must leave the native update-snapshot index pending", err)
	}
	if err := features.Initialize(ctx); err == nil {
		t.Fatal("selected update-snapshot worker initialized without its native subject index")
	}
	source, err := stores.UserAnonymizationUpdateSnapshotMigrationSource()
	if err != nil {
		t.Fatal(err)
	}
	history, err := source.Load(ctx)
	if err != nil || len(history) != 1 || history[0].TransactionMode() != migrations.TransactionModeNone {
		t.Fatal("the concurrent update-snapshot index entered the transactional migration plan", err)
	}
	db := stdlib.OpenDBFromPool(pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	backend, err = backend.ForNamespace(reference.UserAnonymizationUpdateSnapshotMigrationNamespace)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(source, backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("apply the real concurrent update-snapshot index", err)
	}
	check, err = stores.ReferenceMigrationCheck(ctx, request)
	if err != nil || len(check.Statuses) != 1 || check.Statuses[0].Compatibility != reference.MigrationCompatible {
		t.Fatal("the native update-snapshot index did not satisfy selected session readiness", err)
	}
	schema := pgx.Identifier{sessionSchema}.Sanitize()
	if _, err := pool.Raw().Exec(ctx, `ALTER INDEX `+schema+`.session_updates_subject_order RENAME TO displaced_update_snapshot_index`); err != nil {
		t.Fatal("displace only the disposable fixture's physical update index", err)
	}
	initializationErr := features.Initialize(ctx)
	if _, err := pool.Raw().Exec(ctx, `ALTER INDEX `+schema+`.displaced_update_snapshot_index RENAME TO session_updates_subject_order`); err != nil {
		t.Fatal("restore only the disposable fixture's physical update index", err)
	}
	if initializationErr == nil {
		t.Fatal("applied migration history masked the selected worker's missing physical update index")
	}
}

type referenceAnonymizationUpdateSnapshotPolicy struct{}

func (referenceAnonymizationUpdateSnapshotPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	r := c.Request
	if r.Tenant == otpTenant && c.PolicyRevision == 9 && r.Subject.Kind == authorization.SubjectUser &&
		(r.Action == "identity.session.update" || r.Action == "identity.session.update.recover") &&
		r.Resource.Type == "identity.user" && string(r.Resource.ID) == string(r.Subject.ID) {
		return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
	}
	return (referenceRegistrationPolicy{}).Decide(ctx, c)
}

type referenceOriginalUpdateSnapshot struct {
	owner    *session.CookieSessionUpdater
	prepared session.PreparedCookieUpdate
	recovery session.UpdateResult
}

type referenceAnonymizationUpdateSnapshots struct {
	schema                       string
	target, survivor             identity.UserID
	targetBefore, survivorBefore string
	originals                    map[identity.UserID][]referenceOriginalUpdateSnapshot
}

func newReferenceAnonymizationUpdateSnapshots(t *testing.T, c reference.StoreConfiguration) referenceAnonymizationUpdateSnapshots {
	t.Helper()
	if !c.Session.DeviceHistory || !c.Session.UpdateSnapshotAnonymizationHistory || c.Session.RotationHistory || c.HTTPSession.LabelUpdate != nil || c.HTTPSession.SelfDeviceInventory {
		t.Fatal("snapshot cleanup requires only device history, with rotation and device routes unselected")
	}
	return referenceAnonymizationUpdateSnapshots{
		schema:    pgx.Identifier{c.Session.Native.Execution.Repository.Schema}.Sanitize(),
		originals: make(map[identity.UserID][]referenceOriginalUpdateSnapshot),
	}
}

func (fixture referenceAnonymizationUpdateSnapshots) commit(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, human *organizationTestHuman) {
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
	executor, err := sessionpg.NewCookieUpdateExecutor(f.pool, sessionpg.UpdateExecutorConfig{Execution: execution, Sessions: reader}, c.Session.CSRFKeys)
	if err != nil {
		t.Fatal(err)
	}
	base, err := session.NewSessionUpdater(reader, executor, session.UpdateConfig{PolicyID: execution.PolicyID, PolicyVersion: execution.PolicyVersion, MaximumDuration: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	owner, err := session.NewCookieSessionUpdater(base, c.PasswordSignin.Native.CSRFKey, c.Session.CSRFKeys)
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.ParseToken(human.cookies[0].Value)
	if err != nil {
		t.Fatal("original authenticated cookie unavailable", err)
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	for _, label := range []string{"Private original device", "Private revised device"} {
		caller, err := reader.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
		if err != nil || !caller.Authenticated {
			t.Fatal("authenticate the genuine original session before its native update", err)
		}
		source, err := caller.Session.Bindings()
		if err != nil || source.UserID != human.user || source.SessionID != human.sessionID {
			t.Fatal("native update selected another original user or session", err)
		}
		proof, err := session.ParseCSRFToken(human.csrf)
		if err != nil {
			t.Fatal(err)
		}
		id, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		prepared, err := owner.Prepare(caller, session.UpdatePreparation{CommandID: id, CorrelationID: "m37-original-update", SessionID: source.SessionID, ExpectedVersion: source.Version, DeviceLabel: label}, proof)
		if err != nil {
			t.Fatal(err)
		}
		committed, err := owner.Update(ctx, prepared)
		if err != nil || committed.CommitOutcome != identity.CommitOutcomeCommitted || committed.Device.Label != label || committed.CommandID != id {
			t.Fatal("commit genuine protected native update before factor enrollment and anonymization", err)
		}
		replacement, err := committed.Synchronizer()
		if err != nil {
			t.Fatal(err)
		}
		human.csrf, err = replacement.Reveal()
		if err != nil {
			t.Fatal(err)
		}
		recovery, err := owner.Recover(ctx, prepared)
		if err != nil || recovery.CommitOutcome != identity.CommitOutcomeCommitted || recovery.CommandID != id || !recovery.Replayed || recovery.Session != (session.Session{}) || recovery.Device != (session.Device{}) {
			t.Fatal("observe the exact original committed update without disclosing metadata", err)
		}
		fixture.originals[human.user] = append(fixture.originals[human.user], referenceOriginalUpdateSnapshot{owner, prepared, recovery})
	}
}

func (fixture referenceAnonymizationUpdateSnapshots) history(t *testing.T, ctx context.Context, f liveStores, user identity.UserID) string {
	t.Helper()
	var rows string
	if err := f.pool.Raw().QueryRow(ctx, "SELECT COALESCE(jsonb_agg(to_jsonb(u) ORDER BY command_id),'[]'::jsonb)::text FROM "+fixture.schema+`.session_updates u WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(user)).Scan(&rows); err != nil {
		t.Fatal("observe the original user's complete update history", err)
	}
	return rows
}

func (fixture *referenceAnonymizationUpdateSnapshots) freeze(t *testing.T, ctx context.Context, f liveStores, target, survivor identity.UserID) {
	t.Helper()
	fixture.target, fixture.survivor = target, survivor
	for _, user := range []identity.UserID{target, survivor} {
		var intact int
		if err := f.pool.Raw().QueryRow(ctx, "SELECT count(*) FROM "+fixture.schema+`.session_updates WHERE tenant_id=$1 AND user_id=$2 AND source_record IS NOT NULL AND successor_record IS NOT NULL AND disposal_cascade_id IS NULL AND disposal_generation IS NULL`, otpTenant, string(user)).Scan(&intact); err != nil || intact != 2 || len(fixture.originals[user]) != 2 {
			t.Fatal("fixture requires exactly two genuinely committed intact update pairs per original user", err)
		}
	}
	fixture.targetBefore = fixture.history(t, ctx, f, target)
	fixture.survivorBefore = fixture.history(t, ctx, f, survivor)
}

func proveReferenceUserAnonymizationUpdateSnapshots(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, fixture referenceAnonymizationUpdateSnapshots, admitted identity.CommandResult) {
	t.Helper()
	worker, err := features.UserAnonymizationUpdateSnapshots()
	if err != nil || worker == nil || admitted.UserAnonymize == nil || admitted.Binding.UserID != fixture.target {
		t.Fatal("selected update-snapshot worker or original admitted target unavailable", err)
	}
	if fixture.history(t, ctx, f, fixture.target) != fixture.targetBefore || fixture.history(t, ctx, f, fixture.survivor) != fixture.survivorBefore {
		t.Fatal("anonymization admission changed original historical update pairs")
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID,
		CascadeID: admitted.UserAnonymize.CascadeID, Generation: admitted.UserAnonymize.Generation}
	retained := func() string {
		t.Helper()
		var state string
		err := f.pool.Raw().QueryRow(ctx, `SELECT jsonb_build_object(
 'updates',(SELECT jsonb_agg(to_jsonb(u)-'source_record'-'successor_record'-'disposal_cascade_id'-'disposal_generation' ORDER BY command_id) FROM `+fixture.schema+`.session_updates u WHERE tenant_id=$1),
 'sessions',(SELECT jsonb_agg(to_jsonb(s) ORDER BY session_id) FROM `+fixture.schema+`.sessions s WHERE tenant_id=$1),
 'families',(SELECT jsonb_agg(to_jsonb(s) ORDER BY family_id) FROM `+fixture.schema+`.families s WHERE tenant_id=$1),
 'labels',(SELECT jsonb_agg(to_jsonb(s) ORDER BY session_id) FROM `+fixture.schema+`.session_labels s WHERE tenant_id=$1),
 'users',(SELECT jsonb_agg(to_jsonb(u) ORDER BY user_id) FROM identity.users u WHERE tenant_id=$1),
 'commands',(SELECT jsonb_agg(to_jsonb(c) ORDER BY purpose,command_id) FROM identity.commands c WHERE tenant_id=$1),
 'cascades',(SELECT jsonb_agg(to_jsonb(c) ORDER BY cascade_id,generation) FROM identity.user_anonymize_cascades c WHERE tenant_id=$1),
 'consumers',(SELECT jsonb_agg(to_jsonb(c) ORDER BY cascade_id,generation,ordinal) FROM identity.user_anonymize_consumers c WHERE tenant_id=$1))::text`, otpTenant).Scan(&state)
		if err != nil {
			t.Fatal("observe original digests, receipts, live sessions and pending lifecycle", err)
		}
		return state
	}
	before := retained()
	wrong := scope
	wrong.UserID = fixture.survivor
	stale := scope
	stale.Generation++
	for _, rejected := range []kernel.UserAnonymizeCascadeScope{wrong, stale} {
		if got, err := worker.Sweep(ctx, rejected, 1); err == nil || got != (sessionpg.SessionUpdateSnapshotSweepResult{}) {
			t.Fatal("unadmitted subject or generation reached historical snapshots", err)
		}
	}
	if fixture.history(t, ctx, f, fixture.target) != fixture.targetBefore || retained() != before {
		t.Fatal("rejected scope changed original snapshots or retained evidence")
	}
	if admitted.UserAnonymize.LegalHold {
		if got, err := worker.Sweep(ctx, scope, 1); err != nil || got != (sessionpg.SessionUpdateSnapshotSweepResult{State: sessionpg.SessionUpdateSnapshotsRetainedUnderHold}) {
			t.Fatal("the actually held admitted subject did not preserve update snapshots", err)
		}
		if fixture.history(t, ctx, f, fixture.target) != fixture.targetBefore {
			t.Fatal("held snapshot sweep changed the original update history")
		}
	} else {
		for pass, want := range []sessionpg.SessionUpdateSnapshotSweepResult{
			{Removed: 1, State: sessionpg.SessionUpdateSnapshotsRemaining},
			{Removed: 1, State: sessionpg.SessionUpdateSnapshotsDrained},
			{State: sessionpg.SessionUpdateSnapshotsDrained},
		} {
			if got, err := worker.Sweep(ctx, scope, 1); err != nil || got != want {
				t.Fatal("bounded snapshot sweep did not drain exactly the original committed pairs", pass, err)
			}
			var intact, disposed int
			if err := f.pool.Raw().QueryRow(ctx, "SELECT count(*) FILTER(WHERE source_record IS NOT NULL AND successor_record IS NOT NULL AND disposal_cascade_id IS NULL AND disposal_generation IS NULL), count(*) FILTER(WHERE source_record IS NULL AND successor_record IS NULL AND disposal_cascade_id=$3 AND disposal_generation=$4) FROM "+fixture.schema+`.session_updates WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(scope.UserID), string(scope.CascadeID), scope.Generation).Scan(&intact, &disposed); err != nil || intact != max(0, 1-pass) || disposed != min(2, pass+1) {
				t.Fatal("sweep did not dispose whole pairs under the original admitted marker", pass, err)
			}
			if retained() != before {
				t.Fatal("snapshot disposal changed safe digests, command receipts, live data or pending lifecycle", pass)
			}
		}
	}
	for _, user := range []identity.UserID{fixture.target, fixture.survivor} {
		for _, original := range fixture.originals[user] {
			got, err := original.owner.Recover(ctx, original.prepared)
			if err != nil || !reflect.DeepEqual(got, original.recovery) {
				t.Fatal("snapshot sweep changed an original committed outcome or disclosed historical metadata", err)
			}
		}
	}
	if fixture.history(t, ctx, f, fixture.survivor) != fixture.survivorBefore || retained() != before {
		t.Fatal("snapshot sweep or recovery changed unrelated history, retained evidence or pending lifecycle")
	}
}
