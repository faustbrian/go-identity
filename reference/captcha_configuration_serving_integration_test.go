//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	emailhttp "github.com/faustbrian/go-identity/http/email"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
	identityoutbox "github.com/faustbrian/go-transactional-outbox/postgres/identity"
	"github.com/jackc/pgx/v5/stdlib"
)

const (
	managedCaptchaHostA = "signup.example.invalid"
	managedCaptchaHostB = "second.example.invalid"
	managedCaptchaHostC = "third.example.invalid"
)

// referenceManagedSigninCaptchaJourney proves that signup and password signin
// CAPTCHA follow the committed managed site revision across 1 to 2 to 3: a
// process serving an old verifier is refused after each change, and a
// recomposition serving the committed verifier is admitted.
type referenceManagedSigninCaptchaJourney struct {
	checks, signupChecks, signupAllowed, verifies atomic.Int32
	profile                                       reference.PasswordSignupCaptchaConfiguration
	managed                                       reference.ManagedCaptchaConfiguration
	// rebind recomposes the HTTPS server serving the verifier for host.
	rebind func(t *testing.T, host string)
	// ready asserts that the Reference migration plan has no pending steps
	// and that the currently served HTTPS server reports readiness.
	ready func(t *testing.T)
}

// referenceManagedCaptchaPolicy admits CAPTCHA issuance for both selected
// operations through their existing fixture policies.
type referenceManagedCaptchaPolicy struct {
	signin referenceSigninCaptchaPolicy
	signup referenceCaptchaRegistrationPolicy
}

func (p referenceManagedCaptchaPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if operation, _ := c.Request.Attributes["identity.captcha.operation"].String(); c.Request.Action == "identity.risk.captcha-issue" && operation == "identity.password.signup" {
		return p.signup.Decide(ctx, c)
	}
	return p.signin.Decide(ctx, c)
}

func (j *referenceManagedSigninCaptchaJourney) policy() authorization.Service {
	return referenceManagedCaptchaPolicy{
		signin: referenceSigninCaptchaPolicy{checks: &j.checks},
		signup: referenceCaptchaRegistrationPolicy{checks: &j.signupChecks, allowed: &j.signupAllowed},
	}
}

func TestReferencePostgresManagedSigninCaptchaRevisionsHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, managedSigninCaptcha: &referenceManagedSigninCaptchaJourney{}})
}

func (j *referenceManagedSigninCaptchaJourney) configure(t *testing.T, c *reference.StoreConfiguration) reference.PasswordSigninCaptchaConfiguration {
	t.Helper()
	fixture := reference.StoreConfiguration{PasswordSignup: &reference.PasswordSignupConfiguration{}}
	selectReferenceSignupCaptcha(t, &fixture, &j.verifies, "hcaptcha")
	j.profile = *fixture.PasswordSignup.Captcha
	policy := c.Velocity.Native.Policy
	if c.DurableAdmission != nil {
		policy = c.DurableAdmission.Policy
	}
	policy, err := policy.WithPasswordSigninCaptcha()
	if err != nil {
		t.Fatal(err)
	}
	admission, err := policy.Admit("identity.password.signin")
	if err != nil {
		t.Fatal(err)
	}
	replay := j.profile.Replay
	replay.Policy = policy
	replayPolicy, err := risk.NewCaptchaReplayPolicy(replay)
	if err != nil {
		t.Fatal(err)
	}
	custody := func(host string) risk.CaptchaEvidenceCustody {
		t.Helper()
		issuer := j.profile.Issuer
		issuer.Replay, issuer.Hostnames = replayPolicy, []string{host}
		out, err := risk.NewCaptchaEvidenceCustody(issuer)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	site := riskpg.CaptchaSiteAuthorityConfig{Schema: "signin_captcha", SiteID: "BAQEBAQEBAQEBAQEBAQEBA", TenantID: otpTenant, Provider: replay.Provider, Site: replay.Site, APIProfile: replay.APIProfile, ConfigurationVersion: replay.ConfigurationVersion, PolicyID: "captcha-policy", PolicyVersion: admission.PolicyVersion, AuthorityNamespace: "captcha-site-admin", MaximumDuration: time.Second}
	caller := authorization.DecisionContext{PolicyRevision: 3, Request: authorization.Request{Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: "AwMDAwMDAwMDAwMDAwMDAw"}, Tenant: authorization.TenantID(otpTenant), Action: authorization.Action(identity.CaptchaSiteConfigurationChangeOperation().OperationID), Resource: authorization.Resource{Type: kernel.CaptchaSiteResource, ID: authorization.ResourceID(site.SiteID)}}}
	query := &kernel.CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 3, Authorization: &captchaReferenceConfigurationPolicy{caller: caller}}
	j.managed = reference.ManagedCaptchaConfiguration{Site: site, Initial: custody(managedCaptchaHostA), Current: custody(managedCaptchaHostB), Next: custody(managedCaptchaHostC), EvidenceKeys: j.profile.Issuer.Keys, Caller: caller, Coordinator: kernel.CoordinatorConfig{MaximumDuration: 2 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}, QueryPolicy: query, AdmissionPolicy: query}, RetentionPolicyVersion: 1}
	// The operator's configuration changes publish canonical lifecycle events.
	c.CanonicalLifecycleOutboxHistory = true
	next, captcha := j.withHost(*c, managedCaptchaHostA)
	*c = next
	return captcha
}

// withHost selects signup and signin CAPTCHA serving the verifier for host.
// Both share the managed evidence schema and site.
func (j *referenceManagedSigninCaptchaJourney) withHost(c reference.StoreConfiguration, host string) (reference.StoreConfiguration, reference.PasswordSigninCaptchaConfiguration) {
	captcha := j.captcha(host)
	signup := *c.PasswordSignup
	shared := reference.PasswordSignupCaptchaConfiguration(captcha)
	signup.Captcha = &shared
	c.PasswordSignup = &signup
	return c, captcha
}

// captcha serves exactly one managed verifier. The loopback provider models
// the selected site's reply: it answers the canonical fixture token, and the
// observed hostname is the served verifier's host.
func (j *referenceManagedSigninCaptchaJourney) captcha(host string) reference.PasswordSigninCaptchaConfiguration {
	issuer := j.profile.Issuer
	issuer.Hostnames = []string{host}
	verify := issuer.Verify
	issuer.Verify = func(ctx context.Context, r risk.CaptchaVerificationRequest) (risk.CaptchaObservation, error) {
		r.Token = []byte(referenceSignupCaptchaToken)
		facts, err := verify(ctx, r)
		if err == nil {
			facts.Hostname.Value = host
		}
		return facts, err
	}
	return reference.PasswordSigninCaptchaConfiguration{
		ConfigurationID: j.profile.ConfigurationID, Schema: "signin_captcha", Replay: j.profile.Replay, Issuer: issuer,
		EnvelopeKeys: j.profile.EnvelopeKeys, CurrentEnvelopeKey: j.profile.CurrentEnvelopeKey, ManagedSite: &j.managed,
	}
}

func (j *referenceManagedSigninCaptchaJourney) prove(t *testing.T, ctx context.Context, f liveStores, workers reference.WorkerSet, client *http.Client, base, origin string, messages <-chan string) {
	t.Helper()
	transport := *client
	transport.Jar = nil
	invoke := func(path string, body any, key string, cookies []*http.Cookie) (*http.Response, []byte) {
		t.Helper()
		encoded, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, bytes.NewReader(encoded))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Origin", origin)
		request.Header.Set("Content-Type", "application/json")
		if key != "" {
			request.Header.Set("Idempotency-Key", key)
		}
		for _, cookie := range cookies {
			request.AddCookie(cookie)
		}
		response, err := transport.Do(request)
		if err != nil {
			t.Fatal("managed CAPTCHA HTTPS exchange", err)
		}
		wire, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(wire) > 16384 || response.TLS == nil {
			t.Fatal("managed CAPTCHA HTTPS response bounds")
		}
		return response, wire
	}
	issue := func(method string) (sessionhttp.PreAuthResponse, []*http.Cookie) {
		t.Helper()
		response, wire := invoke("/v1/session/preauth-issue", map[string]string{"method": method}, "", nil)
		var flow sessionhttp.PreAuthResponse
		if response.StatusCode != http.StatusOK || json.Unmarshal(wire, &flow) != nil || !flow.Issued {
			t.Fatal("managed CAPTCHA browser flow", response.StatusCode)
		}
		return flow, response.Cookies()
	}

	const address = "managed-captcha-recipient@example.invalid"
	const candidate = "synthetic-registration-password"
	j.installSite(t, ctx, f)
	j.ready(t)
	signup := func(email, token string) (int, string, string) {
		t.Helper()
		registration, cookies := issue("signup")
		response, wire := invoke("/v1/password/signup", map[string]any{"flowID": registration.FlowID, "email": email, "password": candidate, "callbackURL": origin + "/confirm", "captchaToken": token}, "reference-managed-captcha-"+token, cookies)
		var out passwordhttp.SignupResponse
		if json.Unmarshal(wire, &out) != nil {
			t.Fatal("managed CAPTCHA signup response", response.StatusCode)
		}
		return response.StatusCode, out.CommitOutcome, out.Error
	}
	if status, outcome, _ := signup(address, "managed-captcha-signup-a"); status != http.StatusOK || outcome != "committed" {
		t.Fatal("revision 1 signup did not admit A", status, outcome)
	}
	var response *http.Response
	var wire []byte
	if _, err := workers.ProcessDeliveryOne(ctx, 0); err != nil {
		t.Fatal(err)
	}
	var link string
	select {
	case link = <-messages:
	case <-ctx.Done():
		t.Fatal("managed CAPTCHA verification message missing")
	}
	callback, err := url.Parse(link)
	if err != nil || callback.Query().Get("token") == "" {
		t.Fatal("managed CAPTCHA verification link")
	}
	response, wire = invoke("/v1/email/verification-confirm", map[string]string{"token": callback.Query().Get("token"), "callback": origin + "/confirm", "commandID": string(commandIDForReference(t))}, "", nil)
	var confirmed emailhttp.ConfirmationResponse
	if response.StatusCode != http.StatusOK || json.Unmarshal(wire, &confirmed) != nil || !confirmed.Confirmed {
		t.Fatal("managed CAPTCHA verified identity", response.StatusCode)
	}

	signin := func(token string) (int, bool, string) {
		t.Helper()
		flow, cookies := issue("password")
		body := map[string]any{"flowID": flow.FlowID, "identifier": address, "password": candidate, "callbackURL": origin + "/reset", "captchaToken": token}
		response, wire := invoke("/v1/password/signin", body, "", cookies)
		var out passwordhttp.SigninResponse
		if json.Unmarshal(wire, &out) != nil {
			t.Fatal("managed CAPTCHA signin response", response.StatusCode)
		}
		return response.StatusCode, out.SignedIn, out.Error
	}
	admitted := func(step, token string) {
		t.Helper()
		before := j.verifies.Load()
		if status, signedIn, _ := signin(token); status != http.StatusOK || !signedIn || j.verifies.Load() != before+1 {
			t.Fatal("committed managed verifier was not admitted after one verification:", step, status)
		}
	}
	refused := func(step, token string) {
		t.Helper()
		// The revision fence refuses before any provider verification.
		before := j.verifies.Load()
		status, signedIn, class := signin(token)
		if status != http.StatusServiceUnavailable || class != "unavailable" || signedIn || j.verifies.Load() != before {
			t.Fatal("superseded managed verifier was not fenced before verification:", step, status, class, j.verifies.Load()-before)
		}
	}

	controls, err := reference.NewManagedCaptchaConfiguration(j.managed, reference.ReferenceDependencies{PostgreSQL: f.pool})
	if err != nil {
		t.Fatal(err)
	}
	change := func(executor *riskpg.CaptchaSiteConfigurationChangeExecutor) {
		t.Helper()
		id, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		command, err := executor.Prepare(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if result, err := executor.Execute(ctx, command); err != nil || result.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("managed configuration change", err)
		}
	}

	admitted("revision 1 serves A", "managed-captcha-a-1")
	change(controls.Initial)
	refused("revision 2 refuses A", "managed-captcha-a-2")
	j.rebind(t, managedCaptchaHostB)
	j.ready(t)
	admitted("revision 2 serves B", "managed-captcha-b-1")
	change(controls.Successor)
	refused("revision 3 refuses B", "managed-captcha-b-2")
	before := j.verifies.Load()
	if status, outcome, class := signup("managed-captcha-b@example.invalid", "managed-captcha-signup-b"); status != http.StatusServiceUnavailable || class != "unavailable" || outcome == "committed" || j.verifies.Load() != before {
		t.Fatal("revision 3 signup did not fence B before verification", status, outcome, class, j.verifies.Load()-before)
	}
	j.rebind(t, managedCaptchaHostC)
	j.ready(t)
	admitted("revision 3 serves C", "managed-captcha-c-1")
	if status, outcome, _ := signup("managed-captcha-c@example.invalid", "managed-captcha-signup-c"); status != http.StatusOK || outcome != "committed" {
		t.Fatal("revision 3 signup did not admit C", status, outcome)
	}
}

// installSite provisions the managed site at revision 1 with verifier A in
// the served evidence schema, using the native migration source, and the
// operator's authorization authority.
func (j *referenceManagedSigninCaptchaJourney) installSite(t *testing.T, ctx context.Context, f liveStores) {
	t.Helper()
	var present bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT to_regclass('authorization_subject_authorities') IS NOT NULL`).Scan(&present); err != nil {
		t.Fatal(err)
	}
	if !present {
		schema, err := authority.AuthoritySchemaMigration(2)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.pool.Raw().Exec(ctx, schema.Up); err != nil {
			t.Fatal(err)
		}
	}
	db := stdlib.OpenDB(*f.pool.Raw().Config().ConnConfig)
	defer db.Close()
	backend, err := migrationpg.New(db)
	if err != nil {
		t.Fatal(err)
	}
	// The operator's documented prerequisites: the canonical lifecycle outbox
	// history (unselected by this graph) and the managed site history.
	for _, owner := range []struct {
		namespace string
		source    migrations.Source
	}{
		{"identity_outbox", identityoutbox.CanonicalLifecycleMigrationSource{}},
		{reference.ManagedCaptchaConfigurationMigrationNamespace, reference.ManagedCaptchaConfigurationMigrationSource{Configuration: j.managed, SiteVersion: 1, ConfigurationVersion: 2, ProvisioningVersion: 3, SuccessorVersion: 4, ValidationVersion: 5}},
	} {
		native, err := backend.ForNamespace(owner.namespace)
		if err != nil {
			t.Fatal(err)
		}
		runner, err := migrations.NewRunner(owner.source, native)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := runner.Up(ctx); err != nil {
			t.Fatal("managed site prerequisite history", owner.namespace, err)
		}
	}
	tx, err := f.pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	r := j.managed.Caller.Request
	if _, err := authority.InitializeAuthority(ctx, tx, authority.AuthorityScope{TenantID: r.Tenant, PolicyNamespace: j.managed.Site.AuthorityNamespace, SubjectID: r.Subject.ID}, time.Second); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

// assertOTPSigninManagedSiteAllOrNone composes the real OTP signin CAPTCHA
// graph with an email signup CAPTCHA on the same evidence schema. Both or
// neither selecting the managed site compose; a one-sided selection in
// either direction is refused by the OTP signin all-or-none rule.
func assertOTPSigninManagedSiteAllOrNone(t *testing.T, ctx context.Context, c reference.StoreConfiguration, deps reference.ReferenceDependencies, profile reference.OTPSigninCaptchaConfiguration) {
	t.Helper()
	if c.PasswordSignup == nil {
		t.Fatal("OTP signin fixture has no signup configuration")
	}
	policy := c.Velocity.Native.Policy
	if c.DurableAdmission != nil {
		policy = c.DurableAdmission.Policy
	}
	admission, err := policy.Admit("identity.otp.signin")
	if err != nil {
		t.Fatal(err)
	}
	replay := profile.Replay
	replay.Policy = policy
	replayPolicy, err := risk.NewCaptchaReplayPolicy(replay)
	if err != nil {
		t.Fatal(err)
	}
	custody := func(host string) risk.CaptchaEvidenceCustody {
		t.Helper()
		issuer := profile.Issuer
		issuer.Replay, issuer.Hostnames = replayPolicy, []string{host}
		out, err := risk.NewCaptchaEvidenceCustody(issuer)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	managed := reference.ManagedCaptchaConfiguration{
		Site:    riskpg.CaptchaSiteAuthorityConfig{Schema: profile.Schema, SiteID: "BAQEBAQEBAQEBAQEBAQEBA", TenantID: otpTenant, Provider: replay.Provider, Site: replay.Site, APIProfile: replay.APIProfile, ConfigurationVersion: replay.ConfigurationVersion, PolicyID: "captcha-policy", PolicyVersion: admission.PolicyVersion, AuthorityNamespace: "captcha-site-admin", MaximumDuration: time.Second},
		Initial: custody(profile.Issuer.Hostnames[0]), Current: custody("second.example.invalid"), Next: custody("third.example.invalid"), EvidenceKeys: profile.Issuer.Keys,
	}
	compose := func(signupManaged, otpManaged bool) error {
		t.Helper()
		signup := reference.PasswordSignupCaptchaConfiguration(profile)
		signup.ConfigurationID = "managed-signup-v1"
		otp := profile
		if signupManaged {
			signup.ManagedSite = &managed
		}
		if otpManaged {
			otp.ManagedSite = &managed
		}
		next := c
		configured := *c.PasswordSignup
		configured.Captcha = &signup
		next.PasswordSignup = &configured
		stores, err := reference.ComposeStoresWithOTPSigninCaptcha(next, deps, otp)
		if err == nil {
			bounded, stop := context.WithTimeout(ctx, 3*time.Second)
			defer stop()
			if closeErr := stores.Close(bounded); closeErr != nil {
				t.Fatal(closeErr)
			}
		}
		return err
	}
	for _, both := range []bool{false, true} {
		if err := compose(both, both); err != nil {
			t.Fatal("consistent managed site selection was refused:", both, err)
		}
	}
	for name, sides := range map[string][2]bool{"signup only": {true, false}, "OTP signin only": {false, true}} {
		var invalid identity.InvalidInputError
		if err := compose(sides[0], sides[1]); !errors.As(err, &invalid) || invalid.Field != "reference_otp_signin_captcha" {
			t.Fatal("one-sided managed site was not refused by OTP signin:", name, err)
		}
	}
}
