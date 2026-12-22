//go:build integration

package postgres_test

import (
	"errors"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	apikeypg "github.com/faustbrian/go-identity/apikey/postgres"
)

func adoptReviewRevision(t *testing.T, f nativeConsumerFixture, configuration apikeypg.ServiceConfig, state apikey.ConfigurationState) (*apikeypg.Service, apikeypg.ServiceConfig) {
	t.Helper()
	return adoptRevisionUntil(t, f, configuration, state, time.Now().UTC().Add(time.Hour).Truncate(time.Microsecond))
}

// retainedRevisionConfig selects the base configuration as the retained
// revision and its next revision as current, without touching storage.
func retainedRevisionConfig(t *testing.T, configuration apikeypg.ServiceConfig, state apikey.ConfigurationState, until time.Time) apikeypg.ServiceConfig {
	t.Helper()
	retainedSpec := configuration.Configuration.Spec()
	retainedSpec.State = state
	retained, err := apikey.NewConfiguration(retainedSpec)
	if err != nil {
		t.Fatal(err)
	}
	current := configuration.Configuration.Spec()
	current.Revision++
	configuration.Configuration, err = apikey.NewConfiguration(current)
	if err != nil {
		t.Fatal(err)
	}
	configuration.RetainedRevision = &apikeypg.RetainedRevisionConfig{Configuration: retained, VerifyUntil: until}
	return configuration
}

func adoptRevisionUntil(t *testing.T, f nativeConsumerFixture, configuration apikeypg.ServiceConfig, state apikey.ConfigurationState, until time.Time) (*apikeypg.Service, apikeypg.ServiceConfig) {
	t.Helper()
	installRevisionMigration(t, f)
	var epochWire string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT authority_version::text FROM identity_api_keys.configurations WHERE tenant_id=$1 AND configuration_id=$2`, string(baselineTenant), configuration.Configuration.Spec().ID).Scan(&epochWire); err != nil {
		t.Fatal(err)
	}
	epoch, err := strconv.ParseUint(epochWire, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	configuration = retainedRevisionConfig(t, configuration, state, until)
	selected, err := apikeypg.NewService(f.pool, configuration)
	if err != nil {
		t.Fatal(err)
	}
	if err := selected.MigrateConfigurationRevision(f.ctx, baselineTenant, epoch); err != nil {
		t.Fatal("actual retained configuration adoption", err)
	}
	return selected, configuration
}

func issueReviewRevisionKey(t *testing.T, f nativeConsumerFixture, service *apikeypg.Service, name string) (apikey.Record, apikey.AtomicVerificationRequest) {
	t.Helper()
	return issueRevisionKeyAs(t, f, service, f.caller, name, time.Now().UTC().Add(48*time.Hour).Truncate(time.Microsecond))
}

func issueRevisionKeyAs(t *testing.T, f nativeConsumerFixture, service *apikeypg.Service, owner apikey.Authentication, name string, expires time.Time) (apikey.Record, apikey.AtomicVerificationRequest) {
	t.Helper()
	key, err := identity.NewIdempotencyKey([]byte("revision-review-" + name))
	if err != nil {
		t.Fatal(err)
	}
	issued, err := service.Create(f.ctx, apikey.CreateRequest{Authentication: owner, IdempotencyKey: key, Name: name, Permissions: []string{"invoice.read"}, ExpiresAt: expires, Network: "192.0.2.31"})
	if err != nil {
		t.Fatal("actual revision review key issuance", err)
	}
	record, ok := issued.Record()
	if !ok {
		t.Fatal("issued revision review metadata missing")
	}
	wire, err := issued.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	secret, err := apikey.ParseSecret(wire)
	if err != nil {
		t.Fatal(err)
	}
	return record, apikey.AtomicVerificationRequest{AttemptID: apikey.VerificationAttemptID(commandID(t)), TenantID: baselineTenant, ConfigurationID: record.ConfigurationID, ConfigurationRevision: record.ConfigurationRevision, Candidate: record.ID, Secret: secret, RequiredPermissions: []string{"invoice.read"}, DebitAmount: 1}
}

func TestRetainedRevisionReviewRegressions(t *testing.T) {
	t.Run("individual-revocation", func(t *testing.T) {
		f := setupCreationMetadataConsumer(t)
		installQuota(t, f)
		configuration := quotaConfiguration(t, f.config, apikey.TokenBucketPolicy{Capacity: 8, RefillAmount: 1, RefillInterval: time.Hour})
		old, target, request := quotaKey(t, f, configuration)
		sibling, siblingRequest := issueReviewRevisionKey(t, f, old, "retained-sibling")
		selected, configuration := adoptReviewRevision(t, f, configuration, apikey.ConfigurationVerifyOnly)
		current, currentRequest := issueReviewRevisionKey(t, f, selected, "current-sibling")
		warm, err := selected.VerifyAndConsume(f.ctx, request)
		if err != nil || warm.Result == nil || warm.Quota == nil || warm.State != apikey.VerificationAttemptDebited {
			t.Fatal("selected verifier could not warm retained key", err)
		}
		policy, err := apikey.NewConfigurationRevisionPolicy(configuration.Configuration, configuration.RetainedRevision.Configuration, configuration.RetainedRevision.VerifyUntil)
		if err != nil {
			t.Fatal(err)
		}
		effective, err := policy.ResolveVerification(target.ConfigurationID, target.ConfigurationRevision, time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		binding, err := apikey.NewSourceAuthorityBinding(*warm.Result, effective, time.Now().UTC())
		if err != nil {
			t.Fatal("warm result could not bind existing source authority", err)
		}
		key, _ := identity.NewIdempotencyKey([]byte("retained-individual-revoke"))
		revoke := apikey.Revocation{Authentication: f.caller, IdempotencyKey: key, KeyID: target.ID, ExpectedVersion: target.Version, Network: "192.0.2.31"}
		receipt, err := selected.Revoke(f.ctx, revoke)
		if err != nil || receipt.Outcome != identity.CommitOutcomeCommitted {
			t.Fatalf("individual retained revocation refused: error_type=%T outcome=%d", err, receipt.Outcome)
		}
		assertStoredKeyState(t, f.ctx, f.pool, baselineTenant, target.ID, apikey.KeyRevoked, target.Version+1, target.AuthorityVersion+1)
		var parentVersion, parentXmin, childXmin, targetXmin string
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT p.authority_version::text,p.xmin::text,r.xmin::text,k.xmin::text FROM identity_api_keys.configurations p JOIN identity_api_keys.retained_revision r USING(tenant_id,configuration_id) JOIN identity_api_keys.keys k USING(tenant_id,configuration_id) WHERE p.tenant_id=$1 AND p.configuration_id=$2 AND k.key_id=$3`, string(baselineTenant), target.ConfigurationID, string(target.ID)).Scan(&parentVersion, &parentXmin, &childXmin, &targetXmin); err != nil {
			t.Fatal(err)
		}
		replayed, err := selected.Revoke(f.ctx, revoke)
		if err != nil || replayed.Outcome != identity.CommitOutcomeCommitted || replayed.Binding != receipt.Binding {
			t.Fatal("retained revocation did not recover exact original receipt", err)
		}
		var afterVersion, afterParent, afterChild, afterTarget string
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT p.authority_version::text,p.xmin::text,r.xmin::text,k.xmin::text FROM identity_api_keys.configurations p JOIN identity_api_keys.retained_revision r USING(tenant_id,configuration_id) JOIN identity_api_keys.keys k USING(tenant_id,configuration_id) WHERE p.tenant_id=$1 AND p.configuration_id=$2 AND k.key_id=$3`, string(baselineTenant), target.ConfigurationID, string(target.ID)).Scan(&afterVersion, &afterParent, &afterChild, &afterTarget); err != nil || afterVersion != parentVersion || afterParent != parentXmin || afterChild != childXmin || afterTarget != targetXmin {
			t.Fatal("original revocation replay rewrote key/configuration/retained authority", err)
		}
		if _, err := selected.ObserveSourceAuthority(f.ctx, binding); !errors.Is(err, apikey.ErrDenied) {
			t.Fatal("warm inherited source observation survived individual revocation", err)
		}
		request.AttemptID = apikey.VerificationAttemptID(commandID(t))
		if out, err := selected.VerifyAndConsume(f.ctx, request); err == nil || out.Result != nil {
			t.Fatal("same warmed verifier admitted individually revoked retained key")
		}
		for _, siblingUse := range []apikey.AtomicVerificationRequest{siblingRequest, currentRequest} {
			if out, err := selected.VerifyAndConsume(f.ctx, siblingUse); err != nil || out.Result == nil || out.Quota == nil || out.Quota.Remaining != 7 {
				t.Fatal("individual revocation disabled a retained/current sibling", err)
			}
		}
		assertStoredKeyState(t, f.ctx, f.pool, baselineTenant, sibling.ID, apikey.KeyActive, sibling.Version, sibling.AuthorityVersion)
		assertStoredKeyState(t, f.ctx, f.pool, baselineTenant, current.ID, apikey.KeyActive, current.Version, current.AuthorityVersion)
		if err := selected.CheckRevisionMigration(f.ctx, baselineTenant); err != nil {
			t.Fatal("individual revocation changed or disabled the shared migration", err)
		}
		t.Log("actual retained individual tombstone, exact original receipt/xmin replay, warm source/verifier denial and unaffected retained/current siblings passed")
	})
	t.Run("unlimited-original-state", func(t *testing.T) {
		f := setupCreationMetadataConsumer(t)
		old, err := apikeypg.NewService(f.pool, f.config)
		if err != nil {
			t.Fatal(err)
		}
		_, request := usageKey(t, f, old)
		original, err := old.VerifyAndConsume(f.ctx, request)
		if err != nil || original.Result == nil || original.State != apikey.VerificationAttemptNotApplicable {
			t.Fatal("original unlimited active verification missing", err)
		}
		adoptReviewRevision(t, f, f.config, apikey.ConfigurationDeprecated)
		assertHistory := func(label string, out apikey.AtomicVerificationResult, err error) {
			t.Helper()
			if !errors.Is(err, apikey.ErrDenied) || out.Validate() != nil || out.Outcome != identity.CommitOutcomeCommitted || out.State != apikey.VerificationAttemptNotApplicable || out.Result != nil || out.Quota != nil || out.Fingerprint != original.Fingerprint || out.Original != original.Original {
				t.Errorf("%s lost validated original unlimited history on principal denial: error_type=%T outcome=%d state=%d principal=%t quota=%t", label, err, out.Outcome, out.State, out.Result != nil, out.Quota != nil)
			}
		}
		replay, err := old.VerifyAndConsume(f.ctx, request)
		assertHistory("stale old-service replay", replay, err)
		query := apikey.VerificationReconcileQuery{AttemptID: request.AttemptID, TenantID: baselineTenant, Fingerprint: original.Fingerprint, Original: original.Original}
		history, err := old.ReconcileVerifyAndConsume(f.ctx, query)
		assertHistory("stale old-service reconciliation", history, err)
	})
}
