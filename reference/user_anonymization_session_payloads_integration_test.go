//go:build integration

package reference_test

import (
	"context"
	"slices"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	"github.com/jackc/pgx/v5"
)

func TestReferencePostgresUserAnonymizationHoldsSessionPayloads(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, userAnonymizationPayloads: true, anonymizeAccountMembers: true, anonymizeLastLogin: true,
	}, true)
}

func proveReferenceUserAnonymizationPayloads(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, c reference.StoreConfiguration, admitted identity.CommandResult) {
	t.Helper()
	worker, err := features.UserAnonymizationSessionPayloads()
	if err != nil || c.HTTPSession != nil && c.HTTPSession.Refresh != nil {
		t.Fatal("the native worker requires a selected graph, not the HTTP refresh route", err)
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID,
		CascadeID: admitted.UserAnonymize.CascadeID, Generation: admitted.UserAnonymize.Generation}
	schema := pgx.Identifier{c.Session.Native.Execution.Repository.Schema}.Sanitize()
	read := func(user identity.UserID) []string {
		t.Helper()
		var ids []string
		if err := f.pool.Raw().QueryRow(ctx, "SELECT COALESCE(array_agg(session_id ORDER BY session_id),'{}') FROM "+schema+`.sessions
 WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), string(user)).Scan(&ids); err != nil {
			t.Fatal("read only the known fixture session identities", err)
		}
		return ids
	}
	actor := identity.UserID(admitted.Binding.ActorID)
	original, admin := read(scope.UserID), read(actor)
	if len(original) < 2 || len(admin) == 0 {
		t.Fatal("expected actual signed-in target and actor sessions")
	}
	other := scope
	other.UserID = actor
	if got, err := worker.Sweep(ctx, other, 1); err == nil || got != (sessionpg.SessionPayloadSweepResult{}) {
		t.Fatal("the unrelated admin reached the original target worker", err)
	}
	if admitted.UserAnonymize.LegalHold {
		got, err := worker.Sweep(ctx, scope, 1)
		if err != nil || got != (sessionpg.SessionPayloadSweepResult{State: sessionpg.SessionPayloadsRetainedUnderHold}) || !slices.Equal(read(scope.UserID), original) {
			t.Fatal("the held account's session payloads were not preserved", got, err)
		}
	} else {
		for i := 1; i <= len(original); i++ {
			want := sessionpg.SessionPayloadsRemaining
			if i == len(original) {
				want = sessionpg.SessionPayloadsDrained
			}
			got, err := worker.Sweep(ctx, scope, 1)
			if err != nil || got != (sessionpg.SessionPayloadSweepResult{Removed: 1, State: want}) {
				t.Fatal("the selected sweep did not remove one original payload", got, want, err)
			}
		}
		got, err := worker.Sweep(ctx, scope, 1)
		if err != nil || got != (sessionpg.SessionPayloadSweepResult{State: sessionpg.SessionPayloadsDrained}) || len(read(scope.UserID)) != 0 {
			t.Fatal("repeat sweep recreated or removed another payload", got, err)
		}
		var retired int
		if err := f.pool.Raw().QueryRow(ctx, "SELECT count(DISTINCT session_id) FROM "+schema+`.token_claims
 WHERE tenant_id=$1 AND session_id=ANY($2::text[]) AND retired`, string(scope.TenantID), original).Scan(&retired); err != nil || retired != len(original) {
			t.Fatal("the original session digests did not all remain terminal", retired, err)
		}
	}
	if !slices.Equal(read(actor), admin) {
		t.Fatal("target sweeping changed the original admin's sessions")
	}
	var pending bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM identity.user_anonymize_cascades
 WHERE tenant_id=$1 AND user_id=$2 AND cascade_id=$3 AND state='pending')`, string(scope.TenantID), string(scope.UserID), string(scope.CascadeID)).Scan(&pending); err != nil || !pending {
		t.Fatal("session payloads alone changed the cascade state", err)
	}
}
