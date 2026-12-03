//go:build integration

package reference_test

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
)

func TestReferenceDurableLastLoginPreferencesHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, sessionDurableLastLogin: true})
}

func configureReferenceDurableLastLogin(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	if c.Session == nil || c.PasswordSignin == nil || c.HTTPPasswordSignin == nil {
		t.Fatal("durable login acceptance requires the real baseline password graph")
	}
	policy, err := session.NewLastLoginMethodPolicy(session.LastLoginMethodPolicyConfig{
		Namespace: "reference.durable-last-login", NoticeVersion: "login-method.explicit.1",
		Methods: []session.LoginMethodID{"password"}, Retention: 72 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	c.Session.LastLoginMethodHistory = true
	c.Session.LastLoginMethod = &policy
}

func proveReferenceDurableLastLogin(t *testing.T, ctx context.Context, c reference.StoreConfiguration, features reference.FeatureSet, user identity.UserID, cookies []*http.Cookie, csrf string, fresh func(...string) ([]*http.Cookie, string)) {
	t.Helper()
	service, err := features.SessionLastLoginMethods()
	if err != nil {
		t.Fatal("selected durable service missing", err)
	}
	primary, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	attributes, err := c.Session.Native.Cookie.DeletionAttributes()
	if err != nil {
		t.Fatal(err)
	}
	adopt := func(cookies []*http.Cookie, proof string) (session.GetRequest, session.CSRFToken, session.SessionSpec) {
		t.Helper()
		if len(cookies) != 1 || cookies[0].Name != attributes.Name {
			t.Fatal("durable native selection changed the browser cookie profile")
		}
		token, err := session.ParseToken(cookies[0].Value)
		if err != nil {
			t.Fatal("origin session cookie malformed")
		}
		credential, err := session.NewCredential(session.CredentialCookie, token)
		if err != nil {
			t.Fatal(err)
		}
		source := session.GetRequest{TenantID: otpTenant, Credential: credential}
		observed, err := primary.Get(ctx, source)
		if err != nil || !observed.Authenticated {
			t.Fatal("browser response did not establish the real primary session", err)
		}
		owner, err := observed.Session.Bindings()
		if err != nil || owner.UserID != user || owner.Authentication.Proof.Method != "password" {
			t.Fatal("durable selection changed the original authenticated owner", err)
		}
		csrf, err := session.ParseCSRFToken(proof)
		if err != nil {
			t.Fatal("native synchronizer missing")
		}
		return source, csrf, owner
	}
	read := func(source session.GetRequest, consent, matches bool) session.LastLoginMethodReadResult {
		t.Helper()
		got, err := service.Read(ctx, session.LastLoginMethodReadRequest{TenantID: source.TenantID, Credential: source.Credential, CorrelationID: "durable-last-login"})
		if err != nil || got.Consented != consent || got.Resolution.Matches("password") != matches || !got.ValidUntil.After(time.Now()) {
			t.Fatal("unexpected consent or observation from the native Reference",
				got.Consented, got.Resolution.Observed, err)
		}
		return got
	}
	prepare := func(source session.GetRequest, proof session.CSRFToken, kind session.LastLoginMethodPreferenceKind) reference.SessionLastLoginMethodPreferenceRequest {
		t.Helper()
		id, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		return reference.SessionLastLoginMethodPreferenceRequest{Source: source, Proof: proof, Kind: kind, CommandID: id, CorrelationID: string(id)}
	}
	change := func(req reference.SessionLastLoginMethodPreferenceRequest) {
		t.Helper()
		got, err := service.Change(ctx, req)
		if err != nil || got.Outcome != identity.CommitOutcomeCommitted || got.Binding.CommandID != req.CommandID || got.Binding.UserID != user {
			t.Fatal("original browser preference did not commit", got.Outcome, err)
		}
	}
	original, proof, _ := adopt(cookies, csrf)
	read(original, false, false)
	denied, err := service.Change(ctx, prepare(original, session.CSRFToken{}, session.LastLoginMethodOptIn))
	if !errors.Is(err, session.ErrCSRFDenied) || denied.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("missing original synchronizer admitted durable opt-in", err)
	}
	read(original, false, false)
	optIn := prepare(original, proof, session.LastLoginMethodOptIn)
	change(optIn)
	read(original, true, false)
	current, currentProof, owner := adopt(fresh())
	got := read(current, true, true)
	if got.Resolution.Method != "password" || owner.Authentication.Proof.IssuedAt.IsZero() {
		t.Fatal("fresh real password sign-in did not record its selected method")
	}
	change(prepare(current, currentProof, session.LastLoginMethodClear))
	read(current, true, false)
	later, laterProof, _ := adopt(fresh())
	read(later, true, true)
	change(prepare(later, laterProof, session.LastLoginMethodWithdraw))
	read(later, false, false)
	change(optIn)
	read(later, false, false)
	last, _, _ := adopt(fresh())
	read(last, false, false)
}
