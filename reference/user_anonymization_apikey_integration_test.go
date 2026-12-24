//go:build integration

package reference_test

import (
	"context"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	apikeypg "github.com/faustbrian/go-identity/apikey/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5/stdlib"
)

// TestReferencePostgresUserAnonymizationAPIKey composes the browser API-key
// graph, the one that admits password MFA, with user anonymization, admits a real cascade through the Reference owner, and runs
// the identity/apikey and identity/apikey/valkey consumer for a target that
// owns no key: the drain finishes, both acknowledgements are NotApplicable,
// and both owner applications record them.
func TestReferencePostgresUserAnonymizationAPIKey(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, apiKeyDeleteExpiredHTTPS: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, anonymizePendingStatus: true, anonymizeAPIKey: true,
	}, true)
}

const referenceAPIKeyAnonymizationKeyVersion = 11

func configureReferenceAPIKeyAnonymization(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(referenceAPIKeyAnonymizationKeyVersion, [32]byte{0x6b})
	if err != nil {
		t.Fatal(err)
	}
	c.UserAnonymization.APIKey = &reference.UserAnonymizationAPIKeyConfig{
		CurrentKeyVersion: referenceAPIKeyAnonymizationKeyVersion,
		RetainedKeys:      map[uint32]identity.LifecycleAcknowledgementEvidenceKey{referenceAPIKeyAnonymizationKeyVersion: key},
		BatchSize:         8, EvidenceBatchSize: 256,
	}
}

func installReferenceAPIKeyAnonymizationHistory(t *testing.T, ctx context.Context, f liveStores, stores reference.StoreSet, features reference.FeatureSet) {
	t.Helper()
	if err := features.Initialize(ctx); err == nil {
		t.Fatal("API-key anonymization worker started without its native history")
	}
	source, err := stores.UserAnonymizationAPIKeyMigrationSource()
	if err != nil {
		t.Fatal("read the native API-key anonymization source", err)
	}
	db := stdlib.OpenDBFromPool(f.pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	namespace, err := backend.ForNamespace(reference.UserAnonymizationAPIKeyMigrationNamespace)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(source, namespace)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("apply the native API-key anonymization history", err)
	}
}

func proveReferenceAPIKeyAnonymization(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, admitted identity.CommandResult) {
	t.Helper()
	r := admitted.UserAnonymize
	scope := kernel.UserAnonymizeCascadeScope{TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID, CascadeID: r.CascadeID, Generation: r.Generation}
	worker, err := features.UserAnonymizationAPIKey()
	if err != nil {
		t.Fatal("initialized Reference API-key anonymization worker", err)
	}
	if _, err := worker.ApplyToOwner(ctx, scope); !errors.Is(err, kernel.ErrUserAnonymizeCompletionPending) {
		t.Fatal("the owner did not report the absent acknowledgement as pending", err)
	}
	// The journey's target is held; release only its fixture hold, as the
	// OAuth proof does, so the first erasure can run.
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1
 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold`, string(scope.TenantID), string(scope.UserID)); err != nil {
		t.Fatal("release the disposable target's fixture hold", err)
	}
	var cursor apikeypg.UserAnonymizationCursor
	for range 8 {
		page, err := worker.Scrub(ctx, scope, cursor)
		if err != nil || page.Held {
			t.Fatalf("scrub: %+v err=%v", page, err)
		}
		if page.Done {
			break
		}
		cursor = page.Next
	}
	keys, err := worker.Complete(ctx, scope)
	if err != nil || keys.State != apikeypg.UserAnonymizationApplied || keys.Acknowledgement.Record().Status != identity.LifecycleAcknowledgementNotApplicable || keys.Acknowledgement.Record().ConsumerID != "identity/apikey" {
		t.Fatalf("identity/apikey completion: %+v err=%v", keys, err)
	}
	cache, err := worker.CompleteCache(ctx, scope)
	if err != nil || cache.Acknowledgement.Record().Status != identity.LifecycleAcknowledgementNotApplicable || cache.Acknowledgement.Record().ConsumerID != "identity/apikey/valkey" {
		t.Fatalf("identity/apikey/valkey completion: %+v err=%v", cache, err)
	}
	for name, apply := range map[string]func(context.Context, kernel.UserAnonymizeCascadeScope) (kernel.AppliedUserAnonymizeAPIKey, error){"identity/apikey": worker.ApplyToOwner, "identity/apikey/valkey": worker.ApplyCacheToOwner} {
		applied, err := apply(ctx, scope)
		if err != nil || applied.AppliedAt.IsZero() {
			t.Fatal("owner application", name, err)
		}
		if again, err := apply(ctx, scope); err != nil || again != applied {
			t.Fatal("owner application replay changed", name, err)
		}
	}
	var rows int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.user_anonymize_consumer_applications WHERE tenant_id=$1 AND cascade_id=$2 AND consumer_id IN ('identity/apikey','identity/apikey/valkey')`, string(scope.TenantID), string(scope.CascadeID)).Scan(&rows); err != nil || rows != 2 {
		t.Fatal("owner application rows", rows, err)
	}
}
