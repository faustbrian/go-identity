package postgres

import (
	"errors"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

func TestOriginalOAuthSessionAdmissionPreservesNativeScope(t *testing.T) {
	profile, record, account := oauthSigninEffectFixture(t)
	spec, err := record.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	vector, err := spec.Authority.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	binding := identity.CommandBinding{
		TenantID: spec.TenantID, UserID: spec.UserID, ActorID: identity.ActorID(spec.UserID), ActorKind: authorization.SubjectUser,
		OperationID: "identity.password.set", RecordID: "first-password",
	}
	directory, credential, policy, err := OriginalOAuthSessionAdmission(profile, record, binding)
	if err != nil || directory.GlobalVersion != vector.Global.Version || directory.TenantVersion != vector.Tenant.Version ||
		directory.Query.TenantID != spec.TenantID || credential != account.Credential ||
		policy.Scope.SubjectID != authorization.SubjectID(spec.UserID) || policy.Version != vector.Authorization.Version {
		t.Fatal("original OAuth credential, directory or policy scope changed", err)
	}
	if credential.Credential.ID == identity.CredentialID(binding.RecordID) {
		t.Fatal("the command target replaced the session's authenticating provider credential")
	}
}

func TestOriginalOAuthSessionAdmissionDeniesForeignOrUnsupportedScope(t *testing.T) {
	profile, record, _ := oauthSigninEffectFixture(t)
	spec, _ := record.Bindings()
	binding := identity.CommandBinding{TenantID: spec.TenantID, UserID: spec.UserID, ActorID: identity.ActorID(spec.UserID), ActorKind: authorization.SubjectUser}
	deny := func(t *testing.T, p IdentifierAdmissionConfig, r session.Session, b identity.CommandBinding) {
		t.Helper()
		d, c, a, err := OriginalOAuthSessionAdmission(p, r, b)
		var forbidden identity.ForbiddenError
		if !errors.As(err, &forbidden) || d != (kernel.DirectoryAuthorityAdmission{}) || c != (kernel.CredentialAdmission{}) || a != (kernel.UserAuthorizationAdmission{}) {
			t.Fatal("unsupported OAuth source returned authority expectations", err)
		}
	}
	for name, edit := range map[string]func(*identity.CommandBinding){
		"tenant": func(b *identity.CommandBinding) { b.TenantID = "other" },
		"user":   func(b *identity.CommandBinding) { b.UserID = "other" },
		"actor":  func(b *identity.CommandBinding) { b.ActorID = "other" },
		"kind":   func(b *identity.CommandBinding) { b.ActorKind = authorization.SubjectServiceAccount },
	} {
		t.Run(name, func(t *testing.T) {
			foreign := binding
			edit(&foreign)
			deny(t, profile, record, foreign)
		})
	}
	for name, edit := range map[string]func(*IdentifierAdmissionConfig){
		"audience": func(p *IdentifierAdmissionConfig) { p.Audience = "foreign" },
		"owner":    func(p *IdentifierAdmissionConfig) { p.CredentialOwner = "sso" },
		"method":   func(p *IdentifierAdmissionConfig) { p.AuthenticationMethod = "sso-oidc" },
		"policy":   func(p *IdentifierAdmissionConfig) { p.PolicyNamespace = "foreign" },
	} {
		t.Run(name, func(t *testing.T) {
			foreign := profile
			edit(&foreign)
			deny(t, foreign, record, binding)
		})
	}
	for _, factor := range []session.OptionalAuthorityBinding{
		{}, {Present: true, Binding: session.AuthorityBinding{ScopeKey: "foreign-factor", Version: 19}},
	} {
		changed := spec
		v, _ := changed.Authority.Bindings()
		v.Factor = factor
		var err error
		changed.Authority, err = session.NewAuthoritySnapshot(v)
		if err != nil {
			t.Fatal(err)
		}
		foreign, err := session.NewSession(changed)
		if err != nil {
			t.Fatal(err)
		}
		deny(t, profile, foreign, binding)
	}
	passwordRecord, _, _ := identifierSessionFixture(t)
	deny(t, profile, passwordRecord, binding)
	deny(t, profile, session.Session{}, binding)
}
