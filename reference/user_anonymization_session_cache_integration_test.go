//go:build integration

package reference_test

import (
	"context"
	"errors"
	"net/http"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestReferencePostgresUserAnonymizationSessionValkey(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, anonymizeSessionCache: true, sessionCache: newReferenceSessionCacheProof(t),
	}, true)
}

func configureReferenceSessionCacheAcknowledgement(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(5, [32]byte{0x6E})
	if err != nil {
		t.Fatal(err)
	}
	c.UserAnonymization.SessionCacheAcknowledgement = &sessionpg.SessionCacheAnonymizationCompletionConfiguration{
		CurrentKeyVersion: 5, RetainedKeys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{5: key},
	}
	c.UserAnonymization.EnableSessionCacheOwnerApplication = true
}

func installReferenceSessionAnonymizationCacheIndex(t *testing.T, ctx context.Context, f liveStores, stores reference.StoreSet, features reference.FeatureSet, schema string) {
	t.Helper()
	if err := features.Initialize(ctx); err == nil {
		t.Fatal("anonymization cache worker started without its selected native index")
	}
	source, err := stores.UserAnonymizationSessionCacheMigrationSource()
	if err != nil {
		t.Fatal("read the native cache-target index source", err)
	}
	db := stdlib.OpenDBFromPool(f.pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	namespace, err := backend.ForNamespace(reference.UserAnonymizationSessionCacheMigrationNamespace)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(source, namespace)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("apply the supported concurrent target index", err)
	}
	for _, entry := range []struct{ kind, schema, name string }{
		{"INDEX", schema, "session_issuances_subject_order"}, {"TABLE", schema, "user_anonymize_cache_progress"},
		{"TABLE", schema, "user_anonymize_cache_acknowledgements"}, {"TABLE", "identity", "user_anonymize_consumer_applications"},
	} {
		func() {
			name := pgx.Identifier{entry.schema, entry.name}.Sanitize()
			displaced := pgx.Identifier{entry.schema, "displaced_cache_anonymization_storage"}.Sanitize()
			if _, err := f.pool.Raw().Exec(ctx, "ALTER "+entry.kind+" "+name+" RENAME TO displaced_cache_anonymization_storage"); err != nil {
				t.Fatal("displace the selected disposable cache storage", err)
			}
			defer func() {
				if _, err := f.pool.Raw().Exec(ctx, "ALTER "+entry.kind+" "+displaced+" RENAME TO "+pgx.Identifier{entry.name}.Sanitize()); err != nil {
					t.Error("restore the disposable cache storage", err)
				}
			}()
			if err := features.Initialize(ctx); err == nil {
				t.Fatal("applied ledgers must not mask missing physical cache storage", entry.name)
			}
		}()
	}
	if _, err := f.pool.Raw().Exec(ctx, `ALTER TABLE identity.user_anonymize_consumer_applications
 RENAME CONSTRAINT user_anonymize_consumer_applications_supported_owner TO displaced_cache_application_owner`); err != nil {
		t.Fatal("displace the selected disposable owner constraint", err)
	}
	defer func() {
		if _, err := f.pool.Raw().Exec(ctx, `ALTER TABLE identity.user_anonymize_consumer_applications
 RENAME CONSTRAINT displaced_cache_application_owner TO user_anonymize_consumer_applications_supported_owner`); err != nil {
			t.Error("restore the disposable owner constraint", err)
		}
	}()
	if err := features.Initialize(ctx); err == nil {
		t.Fatal("startup must require the installed Valkey owner constraint, not just the application table")
	}
}

func sessionCacheAnonymizationRequest(t *testing.T, cookiePolicy session.CookiePolicy, cookies []*http.Cookie) session.GetRequest {
	t.Helper()
	attributes, err := cookiePolicy.DeletionAttributes()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cookies {
		if c.Name != attributes.Name {
			continue
		}
		token, err := session.ParseToken(c.Value)
		if err != nil {
			t.Fatal("native login returned invalid cookie custody", err)
		}
		credential, err := session.NewCredential(session.CredentialCookie, token)
		if err != nil {
			t.Fatal(err)
		}
		return session.GetRequest{TenantID: otpTenant, Credential: credential}
	}
	t.Fatal("native session cookie missing")
	return session.GetRequest{}
}

func (p *referenceSessionCacheProof) assertWarmAnonymizationSession(t *testing.T, ctx context.Context, sessions reference.SessionService, policy session.CookiePolicy, cookies []*http.Cookie, user identity.UserID) {
	t.Helper()
	if p == nil {
		t.Fatal("session anonymization requires the real selected Valkey fixture")
	}
	request := sessionCacheAnonymizationRequest(t, policy, cookies)
	if got, err := sessions.Get(ctx, request); err != nil || !got.Authenticated {
		t.Fatal("warm the genuine original admission", err)
	}
	before := p.reads.Load()
	got, err := sessions.Get(ctx, request)
	if err != nil || !got.Authenticated || p.reads.Load() != before {
		t.Fatal("fixture did not hit the actual ordinary cache", err)
	}
	if binding, err := got.Session.Bindings(); err != nil || binding.UserID != user || string(binding.TenantID) != otpTenant {
		t.Fatal("ordinary cached admission changed subject or tenant", err)
	}
}

func (p *referenceSessionCacheProof) proveAnonymizationInvalidation(t *testing.T, ctx context.Context, features reference.FeatureSet, sessions reference.SessionService, policy session.CookiePolicy, targetCookies, actorCookies []*http.Cookie, admitted identity.CommandResult) {
	t.Helper()
	r := admitted.UserAnonymize
	if r == nil || !r.LegalHold {
		t.Fatal("the fixture must exercise the live legal-hold policy")
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID, CascadeID: r.CascadeID, Generation: r.Generation}
	target := sessionCacheAnonymizationRequest(t, policy, targetCookies)
	actor := sessionCacheAnonymizationRequest(t, policy, actorCookies)
	before := p.reads.Load()
	if got, err := sessions.Get(ctx, target); err != nil || !got.Authenticated || p.reads.Load() != before {
		t.Fatal("the warm pre-admission positive must still be present immediately before explicit invalidation", err)
	}
	worker, err := features.UserAnonymizationSessionCacheInvalidation()
	if err != nil {
		t.Fatal("explicit cache worker unavailable", err)
	}
	if got, err := worker.Status(ctx, scope); err != nil || got != (sessionpg.SessionCacheInvalidationProgress{}) {
		t.Fatal("admission alone must not run cache invalidation", err)
	}
	if got, err := worker.Acknowledge(ctx, scope); err != nil || got.State != sessionpg.SessionCacheAnonymizationRemaining || got.Acknowledgement.Valid() {
		t.Fatal("the graph must not acknowledge a cache with no completed effects", err)
	}
	if got, err := worker.ApplicationStatus(ctx, scope); !errors.Is(err, kernel.ErrUserAnonymizeSessionApplicationAbsent) || got != (kernel.AppliedUserAnonymizeSession{}) {
		t.Fatal("admission alone must not record a Valkey application", err)
	}
	var progress sessionpg.SessionCacheInvalidationProgress
	for range 16 {
		after, err := worker.Invalidate(ctx, scope, 1)
		if err != nil || after.Revision != progress.Revision+1 || after.Confirmed < progress.Confirmed || after.Confirmed > progress.Confirmed+1 {
			t.Fatal("each call must persist at most one confirmed cache effect", err)
		}
		progress = after
		if progress.Exhausted {
			break
		}
	}
	if progress.Confirmed == 0 || !progress.Exhausted {
		t.Fatal("real retained session IDs did not exhaust through the selected Valkey transport")
	}
	if got, err := worker.Status(ctx, scope); err != nil || got != progress {
		t.Fatal("retained status must report the original confirmed prefix", err)
	}
	if got, err := worker.Invalidate(ctx, scope, 1); err != nil || got != progress {
		t.Fatal("an exhausted generation must recover rather than duplicate effects", err)
	}
	before = p.reads.Load()
	if got, err := sessions.Get(ctx, target); err != nil || got.Authenticated || p.reads.Load() <= before {
		t.Fatal("after real invalidation the old positive must miss and the primary must deny", err)
	}
	before = p.reads.Load()
	if got, err := sessions.Get(ctx, actor); err != nil || !got.Authenticated || p.reads.Load() != before {
		t.Fatal("invalidating the target must not discard the administrator's warm session", err)
	}
	if got, err := worker.ApplyToOwner(ctx, scope); err == nil || got != (kernel.AppliedUserAnonymizeSession{}) {
		t.Fatal("exhaustion without a signed acknowledgement must not apply", err)
	}
	settled, err := worker.Acknowledge(ctx, scope)
	if err != nil || settled.State != sessionpg.SessionCacheAnonymizationApplied || !settled.Acknowledgement.Valid() {
		t.Fatal("real exhausted Valkey invalidation should admit the separate signed checkpoint", err)
	}
	proof := settled.Acknowledgement.Record()
	if proof.CascadeID != scope.CascadeID || proof.Generation != scope.Generation || proof.ConsumerID != "identity/session/valkey" ||
		proof.CheckpointVersion != progress.Revision || proof.MutationVersion != progress.Revision {
		t.Fatal("signed acknowledgement must bind the live cache effects to the exact original generation and revision")
	}
	if got, err := worker.AcknowledgementStatus(ctx, scope); err != nil || got.Record() != proof {
		t.Fatal("status must return the original live Valkey acknowledgement", err)
	}
	if got, err := worker.ApplicationStatus(ctx, scope); !errors.Is(err, kernel.ErrUserAnonymizeSessionApplicationAbsent) || got != (kernel.AppliedUserAnonymizeSession{}) {
		t.Fatal("signing must not implicitly apply the acknowledgement", err)
	}
	applied, err := worker.ApplyToOwner(ctx, scope)
	if err != nil || applied.AppliedAt.IsZero() || applied.AcknowledgementDigest != proof.Digest || applied.EvidenceKeyVersion != proof.EvidenceKeyVersion {
		t.Fatal("the native identity owner must retain the exact signed Valkey acknowledgement", err)
	}
	if got, err := worker.ApplyToOwner(ctx, scope); err != nil || got != applied {
		t.Fatal("an explicit owner retry must return the original application", err)
	}
	if got, err := worker.ApplicationStatus(ctx, scope); err != nil || got != applied {
		t.Fatal("owner status must return the exact original Valkey application", err)
	}
}
