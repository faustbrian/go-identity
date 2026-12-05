//go:build integration

package reference_test

import (
	"context"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

func installReferenceUserAnonymizationAccountMemberIndex(t *testing.T, ctx context.Context, stores reference.StoreSet, features reference.FeatureSet, pool *database.Pool, sessionSchema string) {
	t.Helper()
	request := reference.ReferenceMigrationCheckRequest{Modules: []reference.ModuleID{"identity/session/postgres"}}
	check, err := stores.ReferenceMigrationCheck(ctx, request)
	if err != nil || len(check.Statuses) != 1 || check.Statuses[0].Compatibility != reference.MigrationRequired {
		t.Fatal("transactional history must leave the required native account-member index pending", err)
	}
	if err := features.Initialize(ctx); err == nil {
		t.Fatal("selected account-member worker initialized without its native subject index")
	}
	source, err := stores.UserAnonymizationAccountMemberMigrationSource()
	if err != nil {
		t.Fatal(err)
	}
	history, err := source.Load(ctx)
	if err != nil || len(history) != 1 || history[0].TransactionMode() != migrations.TransactionModeNone {
		t.Fatal("account-member index must remain a separate native concurrent suffix", err)
	}
	db := stdlib.OpenDBFromPool(pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	backend, err = backend.ForNamespace(reference.UserAnonymizationAccountMemberMigrationNamespace)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(source, backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("apply the real concurrent account-member index", err)
	}
	check, err = stores.ReferenceMigrationCheck(ctx, request)
	if err != nil || len(check.Statuses) != 1 || check.Statuses[0].Compatibility != reference.MigrationCompatible {
		t.Fatal("native account-member index did not satisfy selected session readiness", err)
	}
	schema := pgx.Identifier{sessionSchema}.Sanitize()
	if _, err := pool.Raw().Exec(ctx, `ALTER INDEX `+schema+`.session_account_subject_order RENAME TO displaced_account_subject_index`); err != nil {
		t.Fatal("displace only the disposable fixture's physical index", err)
	}
	if err := features.Initialize(ctx); err == nil {
		t.Fatal("an applied ledger entry masked a missing physical subject index at startup")
	}
	if _, err := pool.Raw().Exec(ctx, `ALTER INDEX `+schema+`.displaced_account_subject_index RENAME TO session_account_subject_order`); err != nil {
		t.Fatal("restore only the disposable fixture's physical index", err)
	}
}

type referenceAnonymizationAccountMembers struct {
	schema           string
	target, survivor identity.UserID
	targetSessions   []string
	survivorSessions []string
	before           string
}

func prepareReferenceUserAnonymizationAccountMembers(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, origin string, target, survivor identity.UserID) referenceAnonymizationAccountMembers {
	t.Helper()
	fixture := referenceAnonymizationAccountMembers{schema: pgx.Identifier{c.Session.Native.Execution.Repository.Schema}.Sanitize(), target: target, survivor: survivor}
	read := func(user identity.UserID) []string {
		t.Helper()
		rows, err := f.pool.Raw().Query(ctx, "SELECT session_id FROM "+fixture.schema+`.sessions
 WHERE tenant_id=$1 AND user_id=$2 ORDER BY session_id LIMIT 2`, otpTenant, string(user))
		if err != nil {
			t.Fatal("read genuine original fixture sessions", err)
		}
		ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil || len(ids) != 2 {
			t.Fatal("account-member fixture requires two genuinely issued sessions per user", err)
		}
		return ids
	}
	fixture.targetSessions, fixture.survivorSessions = read(target), read(survivor)
	tx, err := f.pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	for i, container := range []string{"a-anonymization-account-set", "b-anonymization-account-set"} {
		active := fixture.targetSessions[i]
		if i == 1 {
			active = fixture.survivorSessions[i]
		}
		_, err := tx.Exec(ctx, "INSERT INTO "+fixture.schema+`.session_account_sets
 (tenant_id,container_id,origin,audience,set_version,digest_version,digest,created_at,expires_at,active_session_id)
 VALUES($1,$2,$3,$4,7,1,decode(repeat('07',32),'hex'),
 '2026-01-01T12:00:00.000000000Z','2099-01-01T13:00:00.000000000Z',$5)`,
			otpTenant, container, origin, c.Session.Native.Validation.Audience, active)
		if err != nil {
			t.Fatal("prepare parent with a genuine active session", err)
		}
		for slot, sessionID := range []string{fixture.targetSessions[i], fixture.survivorSessions[i]} {
			// Use the original stored user/family/session identities without
			// enabling native account switching or any account-set HTTP routes.
			tag, err := tx.Exec(ctx, "INSERT INTO "+fixture.schema+`.session_account_members
 (tenant_id,container_id,slot,session_id,family_id,user_id)
 SELECT tenant_id,$2,$3,session_id,family_id,user_id FROM `+fixture.schema+`.sessions WHERE tenant_id=$1 AND session_id=$4`,
				otpTenant, container, slot+1, sessionID)
			if err != nil || tag.RowsAffected() != 1 {
				t.Fatal("membership must retain exactly the genuine original session identity", err)
			}
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal("commit the deferred genuine active-member references", err)
	}
	fixture.before = fixture.snapshot(t, ctx, f)
	return fixture
}

func (fixture referenceAnonymizationAccountMembers) snapshot(t *testing.T, ctx context.Context, f liveStores) string {
	t.Helper()
	var state string
	err := f.pool.Raw().QueryRow(ctx, `SELECT jsonb_build_object(
 'parents',(SELECT jsonb_agg(to_jsonb(p) ORDER BY container_id) FROM `+fixture.schema+`.session_account_sets p WHERE tenant_id=$1),
 'members',(SELECT jsonb_agg(to_jsonb(m) ORDER BY container_id,slot) FROM `+fixture.schema+`.session_account_members m WHERE tenant_id=$1))::text`, otpTenant).Scan(&state)
	if err != nil {
		t.Fatal("observe the exact original account-set fixture", err)
	}
	return state
}

func proveReferenceUserAnonymizationAccountMembers(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, fixture referenceAnonymizationAccountMembers, admitted identity.CommandResult) {
	t.Helper()
	worker, err := features.UserAnonymizationAccountMembers()
	if err != nil || worker == nil || admitted.UserAnonymize == nil || fixture.target != admitted.Binding.UserID {
		t.Fatal("selected worker or original admitted target unavailable", err)
	}
	if owner, err := features.SessionAccountSets(); err == nil || owner != nil {
		t.Fatal("account-set histories and cleanup worker enabled native account switching")
	}
	if fixture.snapshot(t, ctx, f) != fixture.before {
		t.Fatal("anonymization admission changed the original account-set memberships")
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID,
		CascadeID: admitted.UserAnonymize.CascadeID, Generation: admitted.UserAnonymize.Generation}
	retained := func() string {
		t.Helper()
		var state string
		err := f.pool.Raw().QueryRow(ctx, `SELECT jsonb_build_object(
 'users',(SELECT jsonb_agg(to_jsonb(u) ORDER BY user_id) FROM identity.users u WHERE tenant_id=$1),
 'sessions',(SELECT jsonb_agg(to_jsonb(s) ORDER BY session_id) FROM `+fixture.schema+`.sessions s WHERE tenant_id=$1),
 'families',(SELECT jsonb_agg(to_jsonb(s) ORDER BY family_id) FROM `+fixture.schema+`.families s WHERE tenant_id=$1),
 'claims',(SELECT jsonb_agg(to_jsonb(s) ORDER BY digest_version,digest) FROM `+fixture.schema+`.token_claims s WHERE tenant_id=$1),
 'commands',(SELECT jsonb_agg(to_jsonb(c) ORDER BY purpose,command_id) FROM identity.commands c WHERE tenant_id=$1),
 'effects',(SELECT jsonb_agg(to_jsonb(e) ORDER BY command_id) FROM `+fixture.schema+`.session_account_set_effects e WHERE tenant_id=$1),
 'cascades',(SELECT jsonb_agg(to_jsonb(c) ORDER BY cascade_id,generation) FROM identity.user_anonymize_cascades c WHERE tenant_id=$1),
 'consumers',(SELECT jsonb_agg(to_jsonb(c) ORDER BY cascade_id,generation,ordinal) FROM identity.user_anonymize_consumers c WHERE tenant_id=$1))::text`, otpTenant).Scan(&state)
		if err != nil {
			t.Fatal("observe original command, cascade and retained session state", err)
		}
		return state
	}
	beforeRetained := retained()
	preservedAccounts := func() string {
		t.Helper()
		var state string
		err := f.pool.Raw().QueryRow(ctx, `SELECT jsonb_build_object(
 'custody',(SELECT jsonb_agg(to_jsonb(p)-'set_version'-'active_session_id' ORDER BY container_id) FROM `+fixture.schema+`.session_account_sets p WHERE tenant_id=$1),
 'survivors',(SELECT jsonb_agg(to_jsonb(m) ORDER BY container_id,slot) FROM `+fixture.schema+`.session_account_members m WHERE tenant_id=$1 AND user_id<>$2))::text`,
			otpTenant, string(fixture.target)).Scan(&state)
		if err != nil {
			t.Fatal("observe original survivor membership and parent custody", err)
		}
		return state
	}
	beforePreservedAccounts := preservedAccounts()
	for _, forged := range []kernel.UserAnonymizeCascadeScope{
		{TenantID: scope.TenantID, UserID: scope.UserID, CascadeID: scope.CascadeID, Generation: scope.Generation + 1},
		{TenantID: scope.TenantID, UserID: fixture.survivor, CascadeID: scope.CascadeID, Generation: scope.Generation},
	} {
		if got, err := worker.Sweep(ctx, forged, 1); err == nil || got != (sessionpg.AccountMemberSweepResult{}) {
			t.Fatal("a stale generation or unrelated administrator reached original account memberships", got, err)
		}
	}
	if fixture.snapshot(t, ctx, f) != fixture.before || retained() != beforeRetained {
		t.Fatal("rejected scopes changed original membership or retained admission state")
	}
	if admitted.UserAnonymize.LegalHold {
		if got, err := worker.Sweep(ctx, scope, 1); err != nil || got != (sessionpg.AccountMemberSweepResult{State: sessionpg.AccountMembersRetainedUnderHold}) {
			t.Fatal("the actually held admitted subject did not preserve membership", got, err)
		}
		if fixture.snapshot(t, ctx, f) != fixture.before || retained() != beforeRetained {
			t.Fatal("held membership sweep changed the original account or command state")
		}
		return
	}
	for pass, want := range []sessionpg.AccountMemberSweepResult{
		{Removed: 1, State: sessionpg.AccountMembersRemaining},
		{Removed: 1, State: sessionpg.AccountMembersDrained},
		{State: sessionpg.AccountMembersDrained},
	} {
		if got, err := worker.Sweep(ctx, scope, 1); err != nil || got != want {
			t.Fatal("bounded sweep did not drain exactly the original target memberships", pass, got, err)
		}
		var firstVersion, secondVersion, firstActive, secondActive string
		var targets, survivors int
		err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT set_version::text FROM `+fixture.schema+`.session_account_sets WHERE tenant_id=$1 AND container_id='a-anonymization-account-set'),
 (SELECT set_version::text FROM `+fixture.schema+`.session_account_sets WHERE tenant_id=$1 AND container_id='b-anonymization-account-set'),
 (SELECT COALESCE(active_session_id,'') FROM `+fixture.schema+`.session_account_sets WHERE tenant_id=$1 AND container_id='a-anonymization-account-set'),
 (SELECT COALESCE(active_session_id,'') FROM `+fixture.schema+`.session_account_sets WHERE tenant_id=$1 AND container_id='b-anonymization-account-set'),
 (SELECT count(*) FROM `+fixture.schema+`.session_account_members WHERE tenant_id=$1 AND user_id=$2),
 (SELECT count(*) FROM `+fixture.schema+`.session_account_members WHERE tenant_id=$1 AND user_id=$3)`,
			otpTenant, string(scope.UserID), string(fixture.survivor)).Scan(&firstVersion, &secondVersion, &firstActive, &secondActive, &targets, &survivors)
		wantSecondVersion, wantTargets := "8", 0
		if pass == 0 {
			wantSecondVersion, wantTargets = "7", 1
		}
		if err != nil || firstVersion != "8" || secondVersion != wantSecondVersion || firstActive != "" || secondActive != fixture.survivorSessions[1] || targets != wantTargets || survivors != 2 {
			t.Fatal("sweep changed survivor membership, active custody or one-step CAS", pass, err)
		}
		if retained() != beforeRetained {
			t.Fatal("membership sweep changed original sessions, command evidence or pending cascade", pass)
		}
		if preservedAccounts() != beforePreservedAccounts {
			t.Fatal("membership sweep changed survivor identity, parent credential custody or lifetime", pass)
		}
	}
}
