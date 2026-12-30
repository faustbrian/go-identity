//go:build integration

package reference_test

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	"github.com/jackc/pgx/v5"
)

// TestReferencePostgresPasswordOTPDurableLastMethodHTTPS proves that a
// consented password/OTP completion records "otp", that the preference owner
// reads and withdraws through that password/OTP session, and that a later
// completion after the withdrawal records nothing.
func TestReferencePostgresPasswordOTPDurableLastMethodHTTPS(t *testing.T) {
	witness := &referenceMFALastLoginWitness{method: "otp"}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, mfaOTPEnrollment: true, mfaLastLogin: witness}, true)
	if !witness.completed {
		t.Fatal("the password/OTP last-login journey was not reached")
	}
}

// TestReferencePostgresPasswordSecurityKeyDurableLastMethodHTTPS is the
// password/security-key counterpart: a consented completion records
// "security-key", and none does after the withdrawal.
func TestReferencePostgresPasswordSecurityKeyDurableLastMethodHTTPS(t *testing.T) {
	witness := &referenceMFALastLoginWitness{method: "security-key"}
	p := &referenceSecurityKeyAssertionFixture{}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, securityKeys: true, securityKeyAssertion: p, mfaLastLogin: witness}, true)
	if !witness.completed {
		t.Fatal("the password/security-key last-login journey was not reached")
	}
}

type referenceMFALastLoginContextKey struct{}

// referenceMFALastLoginWitness selects durable last-login history for a
// password/MFA graph whose factor method records through its own completion
// writer, consents with the registration session, and proves the recorded
// method through a genuine completion.
type referenceMFALastLoginWitness struct {
	method    session.LoginMethodID
	policy    session.LastLoginMethodPolicy
	schema    string
	cookie    string
	user      identity.UserID
	consented bool
	completed bool
}

// configure selects history and a policy allowing password and every
// method the graph's password MFA challenge allows, so every completion has
// its writer; each method must have one or composition refuses the graph.
func (w *referenceMFALastLoginWitness) configure(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	if c.PasswordSignin == nil || c.PasswordSignin.MFA == nil {
		t.Fatal("the MFA last-login journey needs password MFA")
	}
	methods := []session.LoginMethodID{"password"}
	allowed := c.PasswordSignin.MFA.AllowedMethods
	if len(allowed) == 0 {
		allowed = []string{"totp"}
	}
	for _, method := range allowed {
		methods = append(methods, session.LoginMethodID(method))
	}
	if !slices.Contains(methods, w.method) {
		t.Fatal("the graph's password MFA does not allow", w.method)
	}
	var err error
	w.policy, err = session.NewLastLoginMethodPolicy(session.LastLoginMethodPolicyConfig{
		Namespace: "reference.password-mfa-method", NoticeVersion: "explicit-v1", Methods: methods, Retention: 72 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	c.Session.LastLoginMethodHistory = true
	c.Session.LastLoginMethod = &w.policy
	w.schema = pgx.Identifier{c.Session.Native.Execution.Repository.Schema}.Sanitize()
	attrs, err := c.Session.Native.Cookie.DeletionAttributes()
	if err != nil {
		t.Fatal(err)
	}
	w.cookie = attrs.Name
}

func (w *referenceMFALastLoginWitness) source(t *testing.T, cookies []*http.Cookie) session.GetRequest {
	t.Helper()
	for _, cookie := range cookies {
		if cookie.Name != w.cookie {
			continue
		}
		token, err := session.ParseToken(cookie.Value)
		if err != nil {
			t.Fatal(err)
		}
		credential, err := session.NewCredential(session.CredentialCookie, token)
		if err != nil {
			t.Fatal(err)
		}
		return session.GetRequest{TenantID: otpTenant, Credential: credential}
	}
	t.Fatal("the session cookie is missing")
	return session.GetRequest{}
}

// observed reads the user's stored observation: whether one exists and its
// method.
func (w *referenceMFALastLoginWitness) observed(t *testing.T, ctx context.Context, f liveStores) (bool, string) {
	t.Helper()
	scope, err := w.policy.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	var method string
	err = f.pool.Raw().QueryRow(ctx, `SELECT COALESCE(method,'') FROM `+w.schema+`.last_login_methods WHERE tenant_id=$1 AND user_id=$2 AND namespace=$3 AND notice_version=$4`,
		string(otpTenant), string(w.user), scope.Namespace, scope.NoticeVersion).Scan(&method)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, ""
	}
	if err != nil {
		t.Fatal("durable observation unavailable", err)
	}
	return true, method
}

// consent opts in with the registration session, before any MFA factor.
func (w *referenceMFALastLoginWitness) consent(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, user identity.UserID, cookies []*http.Cookie, wireCSRF string) {
	t.Helper()
	w.user = user
	service, err := features.SessionLastLoginMethods()
	if err != nil {
		t.Fatal("selected durable preference owner unavailable", err)
	}
	csrf, err := session.ParseCSRFToken(wireCSRF)
	if err != nil {
		t.Fatal(err)
	}
	command, _ := identity.NewCommandID()
	out, err := service.Change(ctx, reference.SessionLastLoginMethodPreferenceRequest{Source: w.source(t, cookies), Proof: csrf, Kind: session.LastLoginMethodOptIn, CommandID: command, CorrelationID: string(command)})
	if err != nil || out.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("the registration session could not consent", err)
	}
	if exists, method := w.observed(t, ctx, f); !exists || method != "" {
		t.Fatal("consent itself recorded an earlier unconsented authentication", exists, method)
	}
	w.consented = true
}

// afterCompletion runs on the first genuine completion with the witness's
// method. It requires the recorded method, reads and withdraws through that
// MFA session, then signs in again with again and requires that nothing is
// recorded without consent.
func (w *referenceMFALastLoginWitness) afterCompletion(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, issued []*http.Cookie, wireCSRF string, again func() ([]*http.Cookie, string)) {
	t.Helper()
	if !w.consented {
		t.Fatal("the completion ran before consent")
	}
	if exists, method := w.observed(t, ctx, f); !exists || method != string(w.method) {
		t.Fatal("a consented completion did not record its own method", w.method, exists, method)
	}
	service, err := features.SessionLastLoginMethods()
	if err != nil {
		t.Fatal(err)
	}
	source := w.source(t, issued)
	read, err := service.Read(ctx, session.LastLoginMethodReadRequest{TenantID: otpTenant, Credential: source.Credential, CorrelationID: "password-mfa-last-login"})
	if err != nil || !read.Consented || !read.Resolution.Matches(w.method) || read.Resolution.Matches("password") {
		t.Fatal("the MFA session did not read its recorded method", w.method, err)
	}
	csrf, err := session.ParseCSRFToken(wireCSRF)
	if err != nil {
		t.Fatal(err)
	}
	command, _ := identity.NewCommandID()
	if out, err := service.Change(ctx, reference.SessionLastLoginMethodPreferenceRequest{Source: source, Proof: csrf, Kind: session.LastLoginMethodWithdraw, CommandID: command, CorrelationID: string(command)}); err != nil || out.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("the MFA session could not withdraw its consent", w.method, err)
	}
	if exists, _ := w.observed(t, ctx, f); exists {
		t.Fatal("withdrawal left an observation", w.method)
	}
	if next, _ := again(); len(next) == 0 {
		t.Fatal("the second completion delivered no session")
	}
	if exists, method := w.observed(t, ctx, f); exists {
		t.Fatal("a completion without consent recorded a method", w.method, method)
	}
	w.completed = true
}
