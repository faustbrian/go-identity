//go:build integration

package reference_test

import (
	"context"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	"github.com/jackc/pgx/v5"
)

func proveReferenceLastLoginAnonymizationRequiresPhysicalTable(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, sessionSchema string) {
	t.Helper()
	schema := pgx.Identifier{sessionSchema}.Sanitize()
	if _, err := f.pool.Raw().Exec(ctx, "ALTER TABLE "+schema+`.last_login_methods RENAME TO displaced_last_login_methods`); err != nil {
		t.Fatal("displace only the disposable fixture's optional preference table", err)
	}
	initializationErr := features.Initialize(ctx)
	if _, err := f.pool.Raw().Exec(ctx, "ALTER TABLE "+schema+`.displaced_last_login_methods RENAME TO last_login_methods`); err != nil {
		t.Fatal("restore only the disposable fixture's optional preference table", err)
	}
	if initializationErr == nil {
		t.Fatal("applied migration history masked the selected worker's missing physical preference table")
	}
}

type referenceAnonymizationLastLoginMethods struct {
	schema           string
	target, survivor identity.UserID
	targetBefore     string
	survivorBefore   string
}

func prepareReferenceUserAnonymizationLastLoginMethods(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, target, survivor identity.UserID) referenceAnonymizationLastLoginMethods {
	t.Helper()
	if !c.Session.LastLoginMethodHistory || c.Session.LastLoginMethod != nil {
		t.Fatal("anonymization must select retained history without enabling tracking")
	}
	fixture := referenceAnonymizationLastLoginMethods{schema: pgx.Identifier{c.Session.Native.Execution.Repository.Schema}.Sanitize(), target: target, survivor: survivor}
	for _, user := range []identity.UserID{target, survivor} {
		if _, err := f.pool.Raw().Exec(ctx, "INSERT INTO "+fixture.schema+`.last_login_methods
 (tenant_id,user_id,namespace,notice_version,consented_at,method,observed_at,expires_at)
 VALUES($1,$2,'a-consent','notice-v1','2026-01-01T10:00:00.000000000Z',NULL,NULL,NULL),
 ($1,$2,'b-observed','notice-v1','2026-01-01T10:00:00.000000000Z','password',
 '2026-01-01T11:00:00.000000000Z','2026-01-01T12:00:00.000000000Z')`, otpTenant, string(user)); err != nil {
			t.Fatal("seed original users' consent-only and observed preferences before admission", err)
		}
	}
	fixture.targetBefore = fixture.preferences(t, ctx, f, target)
	fixture.survivorBefore = fixture.preferences(t, ctx, f, survivor)
	return fixture
}

func (fixture referenceAnonymizationLastLoginMethods) preferences(t *testing.T, ctx context.Context, f liveStores, user identity.UserID) string {
	t.Helper()
	var rows string
	if err := f.pool.Raw().QueryRow(ctx, "SELECT COALESCE(jsonb_agg(to_jsonb(m) ORDER BY namespace),'[]'::jsonb)::text FROM "+fixture.schema+`.last_login_methods m
 WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(user)).Scan(&rows); err != nil {
		t.Fatal("observe original subject's complete preferences", err)
	}
	return rows
}

func proveReferenceUserAnonymizationLastLoginMethods(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, fixture referenceAnonymizationLastLoginMethods, admitted identity.CommandResult) {
	t.Helper()
	worker, err := features.UserAnonymizationLastLoginMethods()
	if err != nil || worker == nil || admitted.UserAnonymize == nil || fixture.target != admitted.Binding.UserID {
		t.Fatal("selected worker or original admitted subject unavailable", err)
	}
	if tracking, err := features.SessionLastLoginMethods(); err == nil || tracking != nil {
		t.Fatal("selected removal and retained migration history enabled advisory tracking")
	}
	if fixture.preferences(t, ctx, f, fixture.target) != fixture.targetBefore || fixture.preferences(t, ctx, f, fixture.survivor) != fixture.survivorBefore {
		t.Fatal("pending admission changed optional preferences before their worker ran")
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID,
		CascadeID: admitted.UserAnonymize.CascadeID, Generation: admitted.UserAnonymize.Generation}
	retained := func() string {
		t.Helper()
		var state string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT jsonb_build_object(
 'users',(SELECT jsonb_agg(to_jsonb(u) ORDER BY user_id) FROM identity.users u WHERE tenant_id=$1 AND user_id IN ($2,$3)),
 'cascades',(SELECT jsonb_agg(to_jsonb(c) ORDER BY cascade_id,generation) FROM identity.user_anonymize_cascades c WHERE tenant_id=$1 AND user_id=$2),
 'consumers',(SELECT jsonb_agg(to_jsonb(c) ORDER BY ordinal) FROM identity.user_anonymize_consumers c WHERE tenant_id=$1 AND cascade_id=$4),
 'commands',(SELECT jsonb_agg(to_jsonb(c) ORDER BY purpose,command_id) FROM identity.commands c WHERE tenant_id=$1))::text`,
			string(scope.TenantID), string(scope.UserID), string(fixture.survivor), string(scope.CascadeID)).Scan(&state); err != nil {
			t.Fatal("observe original pending lifecycle and command state", err)
		}
		return state
	}
	before := retained()
	wrong := scope
	wrong.UserID = fixture.survivor
	stale := scope
	stale.Generation++
	for _, forged := range []kernel.UserAnonymizeCascadeScope{wrong, stale} {
		if got, err := worker.Sweep(ctx, forged, 1); err == nil || got != (sessionpg.LastLoginMethodSweepResult{}) {
			t.Fatal("unadmitted subject or generation reached preferences", got, err)
		}
	}
	if fixture.preferences(t, ctx, f, fixture.target) != fixture.targetBefore {
		t.Fatal("rejected scope changed the target's preferences")
	}
	if admitted.UserAnonymize.LegalHold {
		if got, err := worker.Sweep(ctx, scope, 1); err != nil || got != (sessionpg.LastLoginMethodSweepResult{State: sessionpg.LastLoginMethodsRetainedUnderHold}) {
			t.Fatal("held preference sweep did not preserve the admitted subject", got, err)
		}
		if fixture.preferences(t, ctx, f, fixture.target) != fixture.targetBefore {
			t.Fatal("held sweep changed consent or observed preference")
		}
	} else {
		for pass, want := range []sessionpg.LastLoginMethodSweepResult{
			{Removed: 1, State: sessionpg.LastLoginMethodsRemaining},
			{Removed: 1, State: sessionpg.LastLoginMethodsDrained},
			{State: sessionpg.LastLoginMethodsDrained},
		} {
			if got, err := worker.Sweep(ctx, scope, 1); err != nil || got != want {
				t.Fatal("bounded sweep did not drain exactly the original preferences", pass, got, err)
			}
			var namespaces []string
			if err := f.pool.Raw().QueryRow(ctx, "SELECT COALESCE(array_agg(namespace ORDER BY namespace),'{}') FROM "+fixture.schema+`.last_login_methods
 WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), string(scope.UserID)).Scan(&namespaces); err != nil ||
				pass == 0 && (len(namespaces) != 1 || namespaces[0] != "b-observed") || pass > 0 && len(namespaces) != 0 {
				t.Fatal("bounded removal changed the wrong original namespace", pass, err)
			}
		}
	}
	if fixture.preferences(t, ctx, f, fixture.survivor) != fixture.survivorBefore || retained() != before {
		t.Fatal("preference sweep changed survivor data, pending lifecycle or command evidence")
	}
}
