//go:build integration

package reference_test

import (
	"context"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	oauthpg "github.com/faustbrian/go-oauth-server/postgres"
	"github.com/jackc/pgx/v5/stdlib"
)

// TestReferencePostgresUserAnonymizationOAuthServer composes user anonymization
// with a retained user API-key exchange history schema, the one OAuth server
// schema a graph keeps after disabling its owner. A real cascade is admitted
// through the Reference owner; the oauth-server consumer revokes the target's
// stored grants, tokens and consents there, oauth-server/oidc proves it holds
// nothing, and both owner applications record the acknowledgements.
func TestReferencePostgresUserAnonymizationOAuthServer(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, anonymizePendingStatus: true, anonymizeOAuthServer: true,
	}, true)
}

const (
	referenceOAuthServerAnonymizationKeyVersion = 12
	referenceOAuthServerAnonymizationSchema     = "oauth_user_key_history"
)

func configureReferenceOAuthServerAnonymization(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(referenceOAuthServerAnonymizationKeyVersion, [32]byte{0x6c})
	if err != nil {
		t.Fatal(err)
	}
	c.RetainOAuthUserAPIKeyExchangeHistorySchema = referenceOAuthServerAnonymizationSchema
	c.UserAnonymization.OAuthServer = &reference.UserAnonymizationOAuthServerConfig{
		CurrentKeyVersion: referenceOAuthServerAnonymizationKeyVersion,
		RetainedKeys:      map[uint32]identity.LifecycleAcknowledgementEvidenceKey{referenceOAuthServerAnonymizationKeyVersion: key},
		BatchSize:         2,
	}
}

func installReferenceOAuthServerAnonymizationHistory(t *testing.T, ctx context.Context, f liveStores, stores reference.StoreSet, features reference.FeatureSet) {
	t.Helper()
	if err := features.Initialize(ctx); err == nil {
		t.Fatal("OAuth server anonymization started without its native history")
	}
	// The retained exchange history is the operator's existing schema,
	// installed natively under its own namespace as the exchange left it.
	retained, err := stores.OAuthUserAPIKeyExchangeMigrationSource()
	if err != nil {
		t.Fatal("read the retained OAuth exchange history", err)
	}
	histories, err := stores.UserAnonymizationOAuthServerMigrationSources()
	if err != nil || len(histories) != 1 {
		t.Fatal("read the native OAuth server anonymization histories", len(histories), err)
	}
	db := stdlib.OpenDBFromPool(f.pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	sources := append([]reference.UserAnonymizationOAuthServerMigration{{Namespace: reference.OAuthUserAPIKeyExchangeMigrationNamespace, Source: retained}}, histories...)
	for _, history := range sources {
		namespace, err := backend.ForNamespace(history.Namespace)
		if err != nil {
			t.Fatal(err)
		}
		runner, err := migrations.NewRunner(history.Source, namespace)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := runner.Up(ctx); err != nil {
			t.Fatal("apply the native OAuth server anonymization history", history.Namespace, err)
		}
	}
}

// seedReferenceOAuthServerRows stores inert copies of one user's retained
// exchange state: an active and a revoked grant, each with a token, and a
// consent without the withdrawal history.
func seedReferenceOAuthServerRows(t *testing.T, ctx context.Context, f liveStores, tenant identity.TenantID, user identity.UserID, prefix string) {
	t.Helper()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := f.pool.Raw().Exec(ctx, sql, args...); err != nil {
			t.Fatal("seed retained OAuth state", err)
		}
	}
	schema := referenceOAuthServerAnonymizationSchema
	exec(`INSERT INTO `+schema+`.consents(consent_id,tenant_id,user_id,client_id,client_version,scopes,granted_at,version)
 VALUES(left($3||'-consent-aaaaaaaaaaaaaaaa',22),$1,$2,'client-a',1,'["identity:read"]',now(),1)`, string(tenant), string(user), prefix)
	for i, state := range []string{"active", "revoked"} {
		grant := prefix + "-grant-" + state
		exec(`INSERT INTO `+schema+`.grants(grant_id,tenant_id,user_id,client_id,client_version,client_fingerprint,source_session,scopes,resource,state,created_at,expires_at,version)
 VALUES($1,$2,$3,'client-a',1,decode(repeat('0a',32),'hex'),'[{"Name":"session","Value":"s"}]','["identity:read"]','https://api.example',$4,now(),now()+interval '1 hour',1)`,
			grant, string(tenant), string(user), state)
		exec(`INSERT INTO `+schema+`.artifacts(artifact_id,digest_version,digest,kind,client_id,grant_id,parent_artifact_id,issued_by,created_at,expires_at,state,transition_command,replay_command,payload)
 VALUES($1,1,decode(repeat($2,32),'hex'),1,'client-a',$3,NULL,'issuer',now(),now()+interval '1 minute','active','transition','replay',
 jsonb_build_object('Schema',1,'Request',jsonb_build_object('LoginHint','person@example.com'),'Scopes',jsonb_build_array('identity:read')))`,
			grant+"-code", map[bool]string{true: "1", false: "2"}[prefix == "target"]+string(rune('a'+i)), grant)
	}
}

func proveReferenceOAuthServerAnonymization(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, admitted identity.CommandResult) {
	t.Helper()
	r := admitted.UserAnonymize
	scope := kernel.UserAnonymizeCascadeScope{TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID, CascadeID: r.CascadeID, Generation: r.Generation}
	seedReferenceOAuthServerRows(t, ctx, f, scope.TenantID, scope.UserID, "target")
	seedReferenceOAuthServerRows(t, ctx, f, scope.TenantID, "reference-oauth-neighbor", "neighbor")
	worker, err := features.UserAnonymizationOAuthServer()
	if err != nil {
		t.Fatal("initialized Reference OAuth server anonymization worker", err)
	}
	consumers := []string{oauthpg.UserAnonymizeOAuthServerConsumerID, oauthpg.UserAnonymizeOIDCConsumerID}
	for _, consumer := range consumers {
		if got, err := worker.Contribute(ctx, scope, consumer); err != nil || !got.Held || got.Acknowledgement.Valid() {
			t.Fatal("a held target must not erase or acknowledge", consumer, err)
		}
		if _, err := worker.ApplyToOwner(ctx, scope, consumer); !errors.Is(err, kernel.ErrUserAnonymizeCompletionPending) {
			t.Fatal("the owner did not report the absent acknowledgement as pending", consumer, err)
		}
	}
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1
 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold`, string(scope.TenantID), string(scope.UserID)); err != nil {
		t.Fatal("release the disposable target's fixture hold", err)
	}
	want := map[string]identity.LifecycleAcknowledgementStatus{
		oauthpg.UserAnonymizeOAuthServerConsumerID: identity.LifecycleAcknowledgementApplied,
		oauthpg.UserAnonymizeOIDCConsumerID:        identity.LifecycleAcknowledgementNotApplicable,
	}
	for _, consumer := range consumers {
		var result oauthpg.UserAnonymizeResult
		for calls := 0; result.State != oauthpg.UserAnonymizeApplied && result.State != oauthpg.UserAnonymizeNotApplicable; calls++ {
			if calls > 8 {
				t.Fatal("erasure did not converge", consumer, result.State)
			}
			if result, err = worker.Contribute(ctx, scope, consumer); err != nil || result.Held {
				t.Fatal("bounded erasure batch", consumer, result.State, err)
			}
		}
		record := result.Acknowledgement.Record()
		if record.ConsumerID != consumer || record.CascadeID != scope.CascadeID || record.Status != want[consumer] {
			t.Fatal("acknowledgement", consumer, record.Status)
		}
		if status, err := worker.AcknowledgementStatus(ctx, scope, consumer); err != nil || status.Record() != record {
			t.Fatal("acknowledgement status did not return the original", consumer, err)
		}
		applied, err := worker.ApplyToOwner(ctx, scope, consumer)
		if err != nil || applied.AcknowledgementDigest != record.Digest || applied.EvidenceKeyVersion != record.EvidenceKeyVersion || applied.AppliedAt.IsZero() {
			t.Fatal("the owner did not apply the exact acknowledgement", consumer, err)
		}
		if again, err := worker.ApplyToOwner(ctx, scope, consumer); err != nil || again != applied {
			t.Fatal("a repeated owner application was not idempotent", consumer, err)
		}
		if status, err := worker.ApplicationStatus(ctx, scope, consumer); err != nil || status != applied {
			t.Fatal("application status did not return the original owner application", consumer, err)
		}
	}
	var live, consents, neighbor, applications int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM `+referenceOAuthServerAnonymizationSchema+`.grants WHERE user_id=$2 AND state='active')+
 (SELECT count(*) FROM `+referenceOAuthServerAnonymizationSchema+`.artifacts a JOIN `+referenceOAuthServerAnonymizationSchema+`.grants g USING(grant_id) WHERE g.user_id=$2 AND (a.state='active' OR a.payload ? 'Request')),
 (SELECT count(*) FROM `+referenceOAuthServerAnonymizationSchema+`.consents WHERE user_id=$2),
 (SELECT count(*) FROM `+referenceOAuthServerAnonymizationSchema+`.artifacts WHERE artifact_id LIKE 'neighbor-%' AND state='active' AND payload ? 'Request'),
 (SELECT count(*) FROM identity.user_anonymize_consumer_applications WHERE tenant_id=$1 AND cascade_id=$3 AND consumer_id IN ('oauth-server','oauth-server/oidc'))`,
		string(scope.TenantID), string(scope.UserID), string(scope.CascadeID)).Scan(&live, &consents, &neighbor, &applications); err != nil {
		t.Fatal(err)
	}
	if live != 0 || consents != 0 || neighbor != 2 || applications != 2 {
		t.Fatal("OAuth server erasure", live, consents, neighbor, applications)
	}
	t.Logf("oauth-server erased the retained exchange state of cascade %s and both OAuth server applications were recorded", scope.CascadeID)
}
