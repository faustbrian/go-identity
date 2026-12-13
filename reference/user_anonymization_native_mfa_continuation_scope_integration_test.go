//go:build integration

package reference_test

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestReferencePostgresUserAnonymizationNativeMFAContinuationScopes(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, anonymizePasswordMFAPrimaries: true, anonymizeMFAContinuationScopes: true, anonymizePendingStatus: true,
	}, true)
}

func proveReferenceMFAContinuationScopeSweep(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, admitted identity.CommandResult, original referencePasswordMFAAnonymizationOrigin) {
	t.Helper()
	receipt := admitted.UserAnonymize
	if admitted.Outcome != identity.CommitOutcomeCommitted || receipt == nil || !receipt.LegalHold || receipt.Status != identity.RevocationPending {
		t.Fatal("scope witness requires genuine held admission")
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID,
		CascadeID: receipt.CascadeID, Generation: receipt.Generation}
	if worker, err := features.UserAnonymizationMFAContinuationScopes(); err == nil || worker != nil {
		t.Fatal("anonymization admission alone enabled MFA continuation cleanup")
	}
	if source, err := f.stores.UserAnonymizationMFAContinuationScopeIndexMigrationSource(); err == nil || source != nil {
		t.Fatal("unselected Reference exposed the continuation scope index source")
	}
	stores, selected := f.recomposeMFAContinuationScopes(false)
	worker := applyReferenceContinuationScopeHistory(t, ctx, f, stores, selected)
	passwordWorker, err := features.UserAnonymizationPasswordMFAPrimaries()
	if err != nil {
		t.Fatal(err)
	}
	actor := identity.UserID(admitted.Binding.ActorID)
	before := observeReferenceMFAScopeCustody(t, ctx, f, scope, scope.UserID)
	other := observeReferenceMFAScopeCustody(t, ctx, f, scope, actor)
	if len(before) != 2 || len(other) != 1 || !before[0].scope || !before[1].scope ||
		!before[0].primary || !before[1].primary || !other[0].scope || !other[0].primary ||
		(before[0].command != original.command && before[1].command != original.command) {
		t.Fatal("need two genuine target challenges and an unrelated administrator challenge")
	}
	pending := observeReferencePasswordMaterialAdmission(t, ctx, f, scope, true)
	assertCustody := func(want []referenceMFAScopeCustody) {
		t.Helper()
		if !slices.Equal(observeReferenceMFAScopeCustody(t, ctx, f, scope, scope.UserID), want) ||
			!slices.Equal(observeReferenceMFAScopeCustody(t, ctx, f, scope, actor), other) {
			t.Fatal("disposal altered original history or unrelated administrator custody")
		}
	}
	erase := func(after mfa.ContinuationID, want mfapg.UserAnonymizeContinuationScopePageResult) {
		t.Helper()
		page, err := worker.Sweep(ctx, scope, after, 1)
		if err != nil || page != want {
			t.Fatal("unexpected committed Reference continuation scope disposition", err)
		}
	}
	var invalid identity.InvalidInputError
	if page, err := worker.Sweep(ctx, scope, "", 65); !errors.As(err, &invalid) || page != (mfapg.UserAnonymizeContinuationScopePageResult{}) {
		t.Fatal("out-of-range page returned progress or an unexpected error", err)
	}
	if page, err := worker.Sweep(ctx, scope, "invalid", 1); !errors.As(err, &invalid) || page != (mfapg.UserAnonymizeContinuationScopePageResult{}) {
		t.Fatal("malformed cursor returned progress or an unexpected error", err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if page, err := worker.Sweep(cancelled, scope, "", 1); !errors.Is(err, context.Canceled) || page != (mfapg.UserAnonymizeContinuationScopePageResult{}) {
		t.Fatal("cancelled page returned progress or an unexpected error", err)
	}
	erase("", mfapg.UserAnonymizeContinuationScopePageResult{Held: true})
	assertCustody(before)
	if observeReferencePasswordMaterialAdmission(t, ctx, f, scope, true) != pending {
		t.Fatal("held cleanup changed original anonymization admission")
	}
	tag, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1
 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold`, string(scope.TenantID), string(scope.UserID))
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("release only the selected disposable target's hold", err)
	}
	pending.holdVersion++

	// Erase continuation scope first for one challenge and primary first for
	// the other. The actual Password worker must handle both shapes.
	want := slices.Clone(before)
	want[0].scope, want[0].scopeMarker = false, true
	erase("", mfapg.UserAnonymizeContinuationScopePageResult{NextAfter: before[0].continuation, More: true, Erased: 1})
	assertCustody(want)
	var primaryAfter identity.CommandID
	for i := range want {
		page, err := passwordWorker.Sweep(ctx, scope, primaryAfter, 1)
		if err != nil || page.Disposed != 1 || page.More != (i == 0) || page.Held {
			t.Fatal("password cleanup failed for an original continuation", err)
		}
		which := slices.IndexFunc(want, func(row referenceMFAScopeCustody) bool { return row.command == page.NextAfter })
		if which < 0 || !want[which].primary {
			t.Fatal("password cleanup disposed an unexpected original")
		}
		want[which].primary, want[which].primaryMarker = false, true
		primaryAfter = page.NextAfter
		assertCustody(want)
	}
	assertReferenceAnonymizedMFAOriginRecovery(t, ctx, features, original)
	beforeCommit := slices.Clone(want)
	want[1].scope, want[1].scopeMarker = false, true
	f.mfaContinuationScopeCommit.prove(t, ctx, f, worker, scope, before[0].continuation, beforeCommit, want)
	erase("", mfapg.UserAnonymizeContinuationScopePageResult{})
	assertCustody(want)
	assertReferenceAnonymizedMFAOriginRecovery(t, ctx, features, original)
	if observeReferencePasswordMaterialAdmission(t, ctx, f, scope, false) != pending {
		t.Fatal("scope or primary cleanup acknowledged the pending account")
	}
	if err := stores.Close(ctx); err != nil {
		t.Fatal("stop selected continuation worker before retained restart", err)
	}
	_, retained := f.recomposeMFAContinuationScopes(true)
	if err := retained.Initialize(ctx); err != nil {
		t.Fatal("start the same populated database with history retained", err)
	}
	if got, err := retained.UserAnonymizationMFAContinuationScopes(); err == nil || got != nil {
		t.Fatal("retained history exposes a continuation worker")
	}
	assertCustody(want)
	assertReferenceAnonymizedMFAOriginRecovery(t, ctx, retained, original)
}

func applyReferenceContinuationScopeHistory(t *testing.T, ctx context.Context, f liveStores, stores reference.StoreSet, features reference.FeatureSet) *reference.UserAnonymizationMFAContinuationScopeWorker {
	t.Helper()
	db := stdlib.OpenDBFromPool(f.pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	predecessor, err := backend.ForNamespace("identity_mfa")
	if err != nil {
		t.Fatal(err)
	}
	readInstalled := func() []migrations.Record {
		t.Helper()
		records, err := predecessor.ReadLedger(ctx)
		if err != nil || len(records) == 0 {
			t.Fatal("read original MFA ledger", err)
		}
		return records
	}
	installed := readInstalled()
	if err := features.Initialize(ctx); err == nil {
		t.Fatal("selected worker initialized before native continuation rollout")
	}
	request := applyRequest(t, ctx, stores, []reference.ModuleID{"identity/mfa/postgres"})
	if len(request.Plan.Steps) != 1 || request.Plan.Steps[0].ID != "1600_identity_mfa_continuation_scope_erasure" {
		t.Fatal("continuation scope expansion did not isolate the new transactional step")
	}
	request.CommandID = "migration_mfa_continuation_scope_01"
	request.IdempotencyKey, err = identity.NewIdempotencyKey([]byte("mfa-continuation-scope-expansion-key"))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := stores.ReferenceMigrationApply(ctx, request); err != nil || got.Result.State() != reference.MigrationApplied {
		t.Fatal("apply native continuation scope expansion on populated storage", err)
	}
	installReferencePasswordAnonymizationOriginIndex(t, ctx, features, f.pool, stores.UserAnonymizationMFAContinuationScopeIndexMigrationSource,
		reference.UserAnonymizationMFAContinuationScopeIndexNamespace)
	if !slices.Equal(readInstalled(), installed) {
		t.Fatal("continuation scope rollout changed the installed MFA history")
	}
	if err := features.Initialize(ctx); err != nil {
		t.Fatal("selected Reference continuation worker did not initialize after the rollout", err)
	}
	worker, err := features.UserAnonymizationMFAContinuationScopes()
	if err != nil {
		t.Fatal("selected Reference continuation worker unavailable", err)
	}
	return worker
}

type referenceMFAScopeCustody struct {
	continuation           mfa.ContinuationID
	command                identity.CommandID
	scope, scopeMarker     bool
	primary, primaryMarker bool
	history                string
}

func observeReferenceMFAScopeCustody(t *testing.T, ctx context.Context, f liveStores, scope kernel.UserAnonymizeCascadeScope, user identity.UserID) []referenceMFAScopeCustody {
	t.Helper()
	rows, err := f.pool.Raw().Query(ctx, `SELECT c.continuation_id,p.proof_id,c.original_scope IS NOT NULL,
 COALESCE(c.scope_erased_cascade_id=$3 AND c.scope_erased_generation=$4 AND octet_length(c.scope_erased_primary_digest)=32,false),
 p.record IS NOT NULL,COALESCE(p.erased_cascade_id=$3 AND p.erased_generation=$4,false),
 encode(sha256(convert_to(jsonb_build_array(to_jsonb(j),
 to_jsonb(c)-ARRAY['original_scope','scope_erased_cascade_id','scope_erased_generation','scope_erased_primary_digest'],
 to_jsonb(p)-ARRAY['record','erased_cascade_id','erased_generation','erased_contract_version','erased_contract_fingerprint','erased_retention_policy_version'])::text,'UTF8')),'hex')
 FROM identity_password.mfa_primary_records p
 JOIN identity.commands j USING(tenant_id,purpose,command_id)
 JOIN identity_mfa.continuations c ON (c.tenant_id,c.origin_purpose,c.origin_command_id)=(p.tenant_id,p.purpose,p.command_id)
 WHERE p.tenant_id=$1 AND p.user_id=$2 AND j.state='committed' ORDER BY c.continuation_id`,
		string(scope.TenantID), string(user), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10))
	if err != nil {
		t.Fatal("observe original scope and primary custody without returning material", err)
	}
	defer rows.Close()
	var result []referenceMFAScopeCustody
	for rows.Next() {
		var row referenceMFAScopeCustody
		if err := rows.Scan(&row.continuation, &row.command, &row.scope, &row.scopeMarker, &row.primary, &row.primaryMarker, &row.history); err != nil || len(row.history) != 64 {
			t.Fatal("invalid original scope custody snapshot", err)
		}
		result = append(result, row)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return result
}
