//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	apikeypg "github.com/faustbrian/go-identity/apikey/postgres"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5/stdlib"
)

type referenceAPIKeyAccountBlockPolicy struct {
	status referenceUserStatusAdministrationPolicy
}

func (p *referenceAPIKeyAccountBlockPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if c.Request.Action == "identity.admin.user-ban" || c.Request.Action == "identity.admin.user-unban" {
		return p.status.Decide(ctx, c)
	}
	return (referenceAPIKeyPolicy{}).Decide(ctx, c)
}

type referenceAPIKeyAccountBlockFixture struct {
	live     liveStores
	config   reference.StoreConfiguration
	deps     reference.ReferenceDependencies
	features reference.FeatureSet
	workers  reference.WorkerSet
	worker   deliverypg.WorkerConfig
	client   *http.Client
	origin   string
	messages <-chan string
	policy   *referenceAPIKeyAccountBlockPolicy
}

func newReferenceAPIKeyAccountBlockFixture(t *testing.T, ctx context.Context) referenceAPIKeyAccountBlockFixture {
	t.Helper()
	f := newLiveStoresProfile(t, ctx, false, true)
	c, deps, worker := otpGraphConfiguration(t, f.config)
	deps.PostgreSQL = f.pool
	configureReferencePreAuth(t, &c)
	configureReferenceSignin(t, &c)
	network := httptest.NewUnstartedServer(nil)
	t.Cleanup(network.Close)
	origin := "https://" + network.Listener.Addr().String()
	c.OTP.PreAuth.Origin = origin
	c.Velocity.LeaseDuration, c.Velocity.PrimaryTimeout = 10*time.Second, referenceFixtureSetupTimeout(t)
	c.HTTPRate = &reference.HTTPRateConfiguration{Namespace: "reference-apikey-account-block", IdentifierKey: [32]byte{1}, MaximumDuration: time.Second, Timeout: 500 * time.Millisecond, LockTimeout: 250 * time.Millisecond, RollbackTimeout: 250 * time.Millisecond}
	deviceKey, err := session.NewBrowserDeviceKey(1, bytes.Repeat([]byte{107}, 32))
	if err != nil {
		t.Fatal(err)
	}
	deviceCookie, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_device", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal(err)
	}
	c.HTTPPreAuth = &reference.HTTPPreAuthConfiguration{Lifetime: session.LifetimeConfig{Default: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: 30 * time.Minute, RefreshAfter: time.Minute, FreshFor: 15 * time.Minute}, Device: &session.BrowserDeviceConfig{Namespace: "reference-apikey-account-block", Keys: []session.BrowserDeviceKey{deviceKey}, ActiveVersion: 1, Lifetime: 24 * time.Hour, Cookie: deviceCookie}}
	configureReferencePasswordReset(t, &c, origin, f.pool, true)
	policy := &referenceAPIKeyAccountBlockPolicy{}
	configureReferenceRegistration(t, &c, origin, policy)
	signin := c.PasswordSignin.Native
	c.Session = &reference.SessionConfiguration{Native: sessionpg.SignOutServiceConfig{Execution: sessionpg.IssueExecutorConfig{Repository: signin.Session, Profile: sessionpg.IssueAdmissionConfig(signin.Profile), Coordinator: signin.Coordinator, Authorization: c.OTP.RequestKeys.Policy.Authorization, Clock: clock.System{}, PolicyID: "session-signout", PolicyVersion: 9, AuditRetentionVersion: 1}, Validation: session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: signin.Profile.Audience, MaximumDuration: 2 * time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{signin.Issuance.LookupKey}}, Cookie: signin.Issuance.Cookie, MaximumDuration: 3 * time.Second}, CSRFKeys: []session.CSRFKey{signin.CSRFKey}}
	c.HTTPSession = &reference.HTTPSessionConfiguration{Transport: session.CredentialCookie, TrustedOrigins: []identityhttp.Origin{identityhttp.Origin(origin)}, RateNamespace: "reference-apikey-account-block-session", EmergencyMaximumKeys: 128, Degraded: func(context.Context, identityhttp.SafeRateEvent) error {
		t.Error("account-block fixture unexpectedly used degraded rate admission")
		return nil
	}}
	configureReferencePasswordProtection(t, &c, origin)
	configureReferenceMFAEnrollment(t, &c, origin)
	configureReferencePasswordMFA(t, &c, origin)
	configureReferenceUserStatusAdministration(t, &c)
	selectDurableReferenceAdmission(&c)
	messages := make(chan string, 2)
	deps.DeliverySender = nativeBrowserCodeSender{codes: messages}
	stores, err := reference.ComposeStores(c, deps)
	if err != nil {
		t.Fatal("account-block administrator graph composition", err)
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if err := stores.Close(cleanup); err != nil {
			t.Error("account-block administrator graph cleanup", err)
		}
		if _, err := f.pool.Raw().Exec(cleanup, `DO $$
DECLARE owned_role text;
BEGIN
  FOREACH owned_role IN ARRAY ARRAY['audit_writer','audit_reader','audit_retention'] LOOP
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = owned_role) THEN
      EXECUTE format('DROP OWNED BY %I', owned_role);
      EXECUTE format('DROP ROLE %I', owned_role);
    END IF;
  END LOOP;
END $$`); err != nil {
			t.Error("account-block fixture audit cleanup", err)
		}
	})
	providers, err := reference.ComposeProviders(stores)
	if err != nil {
		t.Fatal(err)
	}
	workers, err := reference.ComposeWorkers(stores, providers, worker)
	if err != nil {
		t.Fatal(err)
	}
	features, err := reference.ComposeFeatures(stores, providers, workers)
	if err != nil {
		t.Fatal(err)
	}
	modules := []reference.ModuleID{"identity/postgres", "identity/risk/postgres", "identity/otp/postgres", "identity/session/postgres", "identity/delivery/postgres", "authorization/postgres", "audit/postgres", "outbox/postgres", "outbox/postgres/identity", "rate-limit/postgres", "identity/password/postgres", "identity/mfa/postgres", "capability/postgres/identity"}
	request := applyRequest(t, ctx, stores, modules)
	if out, err := stores.ReferenceMigrationApply(ctx, request); err != nil || out.Result.State() != reference.MigrationApplied {
		t.Fatal("account-block administrator graph migrations", err)
	}
	policies := identity.PolicySet{
		Authorize:  c.OTP.RequestKeys.Policy.Authorization,
		AssessRisk: func(context.Context, identity.RiskPolicyInput) (identity.RiskPolicyDecision, error) { panic("unused") },
		MapClaims: func(context.Context, identity.ClaimsPolicyInput) (identity.ClaimsPolicyDecision, error) {
			panic("unused")
		},
		DecideRetention: func(context.Context, identity.RetentionPolicyInput) (identity.RetentionPolicyDecision, error) {
			panic("unused")
		},
		Redact: func(context.Context, identity.RedactionPolicyInput) (identity.RedactionPolicyDecision, error) {
			panic("unused")
		},
	}
	serverConfig := reference.ReferenceConfig{Profile: reference.PostgresOnly, Policies: policies, HTTP: identityhttp.TransportPolicy{Network: identityhttp.NetworkConfig{Limits: identityhttp.Limits{MaximumHeaderBytes: 32768, MaximumURLBytes: 4096, MaximumBodyBytes: 16384, MaximumDecodedBytes: 16384, MaximumFields: 64, MaximumDepth: 8}, MaximumForwardedHops: 1, TenantHosts: []identityhttp.TenantHost{{Host: "127.0.0.1", TenantID: otpTenant}}, PublicHosts: []string{"localhost"}}, HandlerTimeout: 4 * time.Second, Document: identityhttp.DocumentConfig{Title: "API-key account-block reference", Version: "1"}}, Migration: reference.MigrationPolicy{LockTimeout: time.Second, CommandRetention: time.Hour}, Workers: reference.WorkerPolicy{MaxConcurrency: 1, LeaseDuration: time.Minute, DrainTimeout: time.Second}, Tenant: reference.TenantPolicy{Resolver: &nativeServerTenant{}}}
	server, err := reference.NewServer(serverConfig, deps, features)
	if err != nil {
		t.Fatal("account-block genuine signup and MFA HTTPS server", err)
	}
	network.Config.Handler = server.Handler()
	network.StartTLS()
	client := network.Client()
	client.Timeout = 5 * time.Second
	if err := features.Initialize(ctx); err != nil {
		t.Fatal("account-block administrator graph initialization", err)
	}
	return referenceAPIKeyAccountBlockFixture{live: f, config: c, deps: deps, features: features, workers: workers, worker: worker, client: client, origin: origin, messages: messages, policy: policy}
}

func TestReferencePostgresAPIKeyValkeyAccountBlock(t *testing.T) {
	if os.Getenv("APIKEY_VALKEY_ENDPOINT") == "" {
		t.Skip("requires an explicit local TLS Valkey fixture")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second+referenceFixtureSetupTimeout(t))
	defer cancel()
	f := newReferenceAPIKeyAccountBlockFixture(t, ctx)
	actorCookies, actorCSRF := referenceImpersonationAdmin(t, ctx, f.client, f.origin, f.origin, f.features, f.workers, f.messages, "valkey-block-administrator")
	sessions, err := f.features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	actor := organizationHumanFromSession(t, ctx, sessions, actorCookies, actorCSRF)
	target := registerReferenceOrganizationHuman(t, ctx, f.client, f.origin, f.origin, f.features, f.workers, f.messages, "valkey-block-target")
	f.policy.status.actor, f.policy.status.target = actor.user, target.user
	if actor.user == target.user {
		t.Fatal("account-block witness requires independent genuine administrator and key owner")
	}
	admin, err := f.features.UserStatusAdministration()
	if err != nil {
		t.Fatal(err)
	}
	synchronizer, err := session.ParseCSRFToken(actorCSRF)
	if err != nil {
		t.Fatal(err)
	}
	var status identity.Status
	var storedVersion, storedAuthority string
	if err := f.live.pool.Raw().QueryRow(ctx, `SELECT status,version::text,authority_version::text FROM identity.users WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(target.user)).Scan(&status, &storedVersion, &storedAuthority); err != nil || status != identity.StatusActive {
		t.Fatal("genuine API-key owner did not begin active", err)
	}
	version, versionErr := strconv.ParseUint(storedVersion, 10, 64)
	authority, authorityErr := strconv.ParseUint(storedAuthority, 10, 64)
	if versionErr != nil || authorityErr != nil || version == 0 || authority == 0 {
		t.Fatal("genuine API-key owner has invalid original status authority")
	}
	key := func(text string) identity.IdempotencyKey {
		t.Helper()
		value, err := identity.NewIdempotencyKey([]byte(text))
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	ban := reference.AdminUserStatusRequest{TenantID: otpTenant, Bearer: auth.NewBearerCredential(actorCookies[0].Value), CSRF: synchronizer, Key: key("reference-valkey-account-block"), UserID: target.user, ExpectedVersion: version, ExpectedAuthorityVersion: authority, Reason: "security"}

	// The native administration owner retains its real MFA-cookie graph. The
	// independent key owner uses only supported single-factor bearer management.
	c := f.config
	configureReferenceAPIKey(t, &c, f.origin)
	configureReferenceAPIKeyValkeyQuota(t, &c)
	signin := *c.PasswordSignin
	signin.Native.Transport, signin.Native.CSRFKey, signin.Native.Issuance.Cookie = password.BearerSignin, session.CSRFKey{}, session.CookiePolicy{}
	signin.MFA, signin.TOTP = nil, nil
	c.PasswordSignin, c.HTTPPasswordSignin, c.HTTPAPIKey = &signin, nil, nil
	c.UserStatusAdministration, c.HTTPUserStatusAdministration = nil, nil
	c.PasswordVerification, c.PasswordChange, c.HTTPPasswordVerification, c.HTTPPasswordChange = nil, nil, nil, nil
	c.MFAEnrollment, c.HTTPMFAEnrollment, c.HTTPMFA = nil, nil, nil
	nativeStores, nativeFeatures := composeReferenceAPIKeyGraph(t, c, f.deps, []deliverypg.WorkerConfig{f.worker})
	// The administrator graph already installed the shared prerequisites. Its
	// MFA history includes password continuation v7, which this single-factor
	// graph intentionally does not select. Apply only the new independent key
	// history rather than revalidate that installed history against a v1 source.
	request := applyRequest(t, ctx, nativeStores, []reference.ModuleID{"identity/apikey/postgres"})
	request.CommandID, request.IdempotencyKey = "migration_apikey_account_block_0001", key("apply-api-key-account-block")
	if out, err := nativeStores.ReferenceMigrationApply(ctx, request); err != nil || out.Result.State() != reference.MigrationApplied {
		t.Fatal("account-block native API-key migrations", err)
	}
	db := stdlib.OpenDBFromPool(f.live.pool.Raw())
	defer db.Close()
	backend, err := migrationpg.New(db)
	if err != nil {
		t.Fatal(err)
	}
	backend, err = backend.ForNamespace("identity_api_key_quotas")
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(apikeypg.QuotaMigrationSource{Version: 7101}, backend)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := runner.Up(ctx); err != nil || len(out.Records()) != 1 {
		t.Fatal("account-block native quota prerequisite", err)
	}
	if err := nativeFeatures.Initialize(ctx); err != nil {
		t.Fatal("account-block native API-key graph initialization", err)
	}
	native, err := nativeFeatures.APIKeys()
	if err != nil {
		t.Fatal(err)
	}
	caller := referenceAPIKeyBearer(t, ctx, nativeFeatures, c, f.origin, target.user, "valkey-block-target@example.invalid")
	issued, err := native.Create(ctx, apikey.CreateRequest{Authentication: caller, IdempotencyKey: key("reference-valkey-block-key"), Name: "Reference account-block projection", Permissions: []string{"invoice.read"}, ExpiresAt: time.Now().UTC().Add(48 * time.Hour).Truncate(time.Microsecond), Network: "127.0.0.1"})
	if err != nil {
		t.Fatal("genuine account-block modern API-key issuance", err)
	}
	record, ok := issued.Record()
	spec := c.APIKey.Configuration.Spec()
	if !ok || record.Owner.Spec().Kind != apikey.OwnerUser || record.Owner.Spec().UserID != target.user || record.ConfigurationID != spec.ID || record.ConfigurationRevision != spec.Revision || record.Status != apikey.KeyActive || spec.Algorithm != apikey.AlgorithmModernHMACSHA256 {
		t.Fatal("account-block witness lacks its genuine modern user key")
	}
	wire, err := issued.Reveal()
	if err != nil {
		t.Fatal("original account-block key reveal unavailable")
	}
	secret, err := apikey.ParseSecret(wire)
	wire = ""
	if err != nil {
		t.Fatal("original account-block modern credential malformed")
	}
	attempt := func() apikey.AtomicVerificationRequest {
		return apikey.AtomicVerificationRequest{AttemptID: apikey.VerificationAttemptID(commandIDForReference(t)), TenantID: otpTenant, ConfigurationID: spec.ID, ConfigurationRevision: spec.Revision, Candidate: record.ID, Secret: secret, RequiredPermissions: []string{"invoice.read"}, DebitAmount: 1}
	}
	observeProjection := selectReferenceAPIKeyValkeyProjection(t, &c, f.live, target.user)
	_, selectedFeatures := composeReferenceAPIKeyGraph(t, c, f.deps, []deliverypg.WorkerConfig{f.worker})
	if err := selectedFeatures.Initialize(ctx); err != nil {
		t.Fatal("account-block selected TLS Valkey graph initialization", err)
	}
	selected, err := selectedFeatures.APIKeys()
	if err != nil {
		t.Fatal(err)
	}
	assertAccepted := func(out apikey.AtomicVerificationResult, request apikey.AtomicVerificationRequest, remaining uint64) {
		t.Helper()
		if out.Validate() != nil || out.AttemptID != request.AttemptID || out.State != apikey.VerificationAttemptDebited || out.Outcome != identity.CommitOutcomeCommitted || out.Result == nil || out.Quota == nil || out.Quota.Remaining != remaining {
			t.Fatal("account-block warmup did not retain one finite native debit")
		}
		result := out.Result
		if result.ValidateAt(c.APIKey.Configuration, time.Now()) != nil || result.Record.ID != record.ID || result.Owner != record.Owner || len(result.Grant) != 1 || result.Grant[0] != "invoice.read" || result.ReadStartedAt.IsZero() || result.VerifiedAt.Before(result.ReadStartedAt) || result.ValidUntil.Sub(result.ReadStartedAt) > 20*time.Second {
			t.Fatal("account-block warmup changed owner, permissions or original evidence bounds")
		}
	}
	coldRequest := attempt()
	cold, err := selected.VerifyAndConsume(ctx, coldRequest)
	if err != nil {
		t.Fatal("account-block selected cold verification", err)
	}
	assertAccepted(cold, coldRequest, 5)
	expiry, err := observeProjection(ctx, *cold.Result)
	if err != nil || expiry.IsZero() || expiry.After(cold.Result.ValidUntil) || !time.Now().Before(expiry) {
		t.Fatal("account-block witness lacks its exact still-warm TLS Valkey entry", err)
	}
	retained, stop := context.WithDeadline(ctx, expiry)
	defer stop()
	assertWarm := func() {
		t.Helper()
		observed, err := observeProjection(retained, *cold.Result)
		if err != nil || !observed.Equal(expiry) || !time.Now().Before(expiry) {
			t.Fatal("account-block witness lost or renewed the original positive projection", err)
		}
	}
	assertWarm()
	warmRequest := attempt()
	warm, err := selected.VerifyAndConsume(retained, warmRequest)
	if err != nil {
		t.Fatal("account-block selected warm verification", err)
	}
	assertAccepted(warm, warmRequest, 4)
	if warm.Result.ValidUntil.After(cold.Result.ValidUntil) || warm.Fingerprint == cold.Fingerprint {
		t.Fatal("account-block warm attempt renewed the original evidence or reused its debit")
	}
	assertWarm()

	blockedAt := time.Now()
	blocked, err := admin.AdminUserBan(retained, ban)
	if err != nil || blocked.CommitOutcome != identity.CommitOutcomeCommitted || blocked.CommandID == "" || blocked.User.ID != target.user || blocked.User.Status != identity.StatusBanned || blocked.User.Version != version+1 || blocked.Revocation.AuthorityVersion != authority+1 || blocked.Revocation.Status != identity.RevocationPending {
		t.Fatal("real administrative account block did not commit the original target", err)
	}
	// No cascade worker or invalidation publisher runs. The exact physical
	// positive remains present, so expiry or eviction cannot explain this denial.
	assertWarm()
	var quotaBalance int64
	var quotaObserved time.Time
	var effects int64
	observeNative := func() {
		t.Helper()
		if err := f.live.pool.Raw().QueryRow(retained, `SELECT balance::bigint,observed_at,(SELECT count(*) FROM identity_api_keys.command_effects WHERE tenant_id=$1 AND key_id=$3) FROM identity_api_keys.quotas WHERE tenant_id=$1 AND configuration_id=$2 AND key_id=$3`, otpTenant, spec.ID, string(record.ID)).Scan(&quotaBalance, &quotaObserved, &effects); err != nil {
			t.Fatal("account-block native quota and effects observation", err)
		}
	}
	observeNative()
	beforeBalance, beforeObserved, beforeEffects := quotaBalance, quotaObserved, effects
	deniedRequest := attempt()
	denied, selectedErr := selected.VerifyAndConsume(retained, deniedRequest)
	var selectedUnknown apikey.ErrDebitOutcomeUnknown
	if !errors.As(selectedErr, &selectedUnknown) || selectedUnknown.AttemptID != deniedRequest.AttemptID || denied.Validate() != nil || denied.AttemptID != deniedRequest.AttemptID || denied.Result != nil || denied.Quota != nil || denied.State != apikey.VerificationAttemptPossibleDebit || denied.Outcome != identity.CommitOutcomeUnknown || time.Since(blockedAt) > 30*time.Second {
		t.Fatal("warm blocked-account verification changed native uncertainty or disclosed a principal", selectedErr)
	}
	assertWarm()
	nativeDenied, nativeErr := native.VerifyAndConsume(retained, deniedRequest)
	var nativeUnknown apikey.ErrDebitOutcomeUnknown
	if !errors.As(nativeErr, &nativeUnknown) || nativeUnknown.AttemptID != deniedRequest.AttemptID || nativeDenied.Validate() != nil || nativeDenied != denied {
		t.Fatal("warm blocked-account denial differs from the exact native attempt", nativeErr)
	}
	assertWarm()
	observeNative()
	if quotaBalance != beforeBalance || !quotaObserved.Equal(beforeObserved) || effects != beforeEffects {
		t.Fatal("blocked-account verification or exact native retry changed quota or key effects")
	}
}
