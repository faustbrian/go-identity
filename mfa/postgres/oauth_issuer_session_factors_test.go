package mfapostgres

import (
	"context"
	"errors"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

func oauthIssuerFactorScope(operation, event string) (identity.CommandBinding, kernel.FeatureRegistration, kernel.LifecyclePlan) {
	f := kernel.FeatureRegistration{
		Contributor: kernel.ContributorDescriptor{Owner: "oauth-server/postgres", ContractID: "identity.oauth-server", Version: 1},
		Operation: identity.FeatureOperation{Owner: "oauth-server", OperationID: operation,
			SchemaID: operation + ".public-password-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired},
	}
	b := identity.CommandBinding{CommandID: "AAAAAAAAAAAAAAAAAAAAAQ", TenantID: "tenant-a", UserID: "user-a",
		ActorID: "user-a", ActorKind: authorization.SubjectUser, OperationID: f.Operation.OperationID,
		SchemaID: f.Operation.SchemaID, SchemaVersion: f.Operation.SchemaVersion, RecordID: "grant-a",
		PolicyID: "oauth-policy", PolicyVersion: 1, CorrelationID: "AAAAAAAAAAAAAAAAAAAAAQ"}
	return b, f, kernel.LifecyclePlan{EventType: event, BeforeVersion: 3, AfterVersion: 4}
}

func TestOAuthIssuerFactorConsumerAdmitsGrantIssuance(t *testing.T) {
	for _, c := range []struct{ operation, event string }{
		{"identity.oauth-server.authorize", "grant.created.v1"},
		{"identity.oauth-server.authorize", "grant.authorized.v1"},
		{"identity.oauth-server.authorize", "grant.scope_changed.v1"},
		{"identity.oauth-server.continue", "grant.authorized.v1"},
		{"identity.oauth-server.continue", "grant.scope_changed.v1"},
		{"identity.oauth-server.token", "grant.code_exchanged.v1"},
		{"identity.oauth-server.token", "grant.refresh_rotated.v1"},
		{"identity.oauth-server.token", "oauth_access.exchanged.v1"},
		{"identity.oauth-server.client-create", "oauth_client.created.v1"},
		{"identity.oauth-server.client-update", "oauth_client.configuration_changed.v1"},
		{"identity.oauth-server.client-delete", "oauth_client.revoked.v1"},
		{"identity.oauth-server.client-rotate-secret", "oauth_client.secret_rotated.v1"},
	} {
		b, f, life := oauthIssuerFactorScope(c.operation, c.event)
		for _, before := range []uint64{0, 3, ^uint64(0) - 1} {
			life.BeforeVersion, life.AfterVersion = before, before+1
			if !oauthIssuerFactorConsumer(b, f, life) {
				t.Fatalf("%s %s at %d refused", c.operation, c.event, before)
			}
		}
	}
}

func TestOAuthIssuerFactorConsumerRejectsOtherWork(t *testing.T) {
	for name, edit := range map[string]func(*identity.CommandBinding, *kernel.FeatureRegistration, *kernel.LifecyclePlan){
		"revocation": func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
			l.EventType = "grant.revoked.v1"
		},
		"token event at authorize": func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
			l.EventType = "grant.code_exchanged.v1"
		},
		"exchange event at authorize": func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
			l.EventType = "oauth_access.exchanged.v1"
		},
		"access revocation at token": func(b *identity.CommandBinding, f *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
			f.Operation.OperationID, f.Operation.SchemaID = "identity.oauth-server.token", "identity.oauth-server.token.public-password-v1"
			b.OperationID, b.SchemaID = f.Operation.OperationID, f.Operation.SchemaID
			l.EventType = "oauth_access.revoked.v1"
		},
		"client event at authorize": func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
			l.EventType = "oauth_client.created.v1"
		},
		"consent delete operation": func(b *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Operation.OperationID, f.Operation.SchemaID = "identity.oauth-server.consent-delete", "identity.oauth-server.consent-delete.public-password-v1"
			b.OperationID, b.SchemaID = f.Operation.OperationID, f.Operation.SchemaID
		},
		"revoke operation": func(b *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Operation.OperationID, f.Operation.SchemaID = "identity.oauth-server.revoke", "identity.oauth-server.revoke.public-password-v1"
			b.OperationID, b.SchemaID = f.Operation.OperationID, f.Operation.SchemaID
		},
		"workload schema": func(b *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Operation.SchemaID = "identity.oauth-server.authorize.configured-workload-v1"
			b.SchemaID = f.Operation.SchemaID
		},
		"schema version": func(b *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Operation.SchemaVersion, b.SchemaVersion = 2, 2
		},
		"operation owner": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Operation.Owner = "oauth-server/oidc"
		},
		"record requirement": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Operation.RecordRequirement = identity.FeatureRecordOmitted
		},
		"anonymous subject": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Operation.SubjectRequirement = identity.FeatureSubjectAnonymousFlow
		},
		"binding operation": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.OperationID = "identity.oauth-server.token"
		},
		"record": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.RecordID = ""
		},
		"contributor": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Contributor.Owner = "identity/session/postgres"
		},
		"contributor contract": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Contributor.ContractID = "identity.session.store"
		},
		"contributor version": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Contributor.Version = 2
		},
		"event index": func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
			l.EventIndex = 1
		},
		"nonsequential versions": func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
			l.AfterVersion = 5
		},
		"overflow": func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
			l.BeforeVersion, l.AfterVersion = ^uint64(0), 0
		},
	} {
		t.Run(name, func(t *testing.T) {
			b, f, life := oauthIssuerFactorScope("identity.oauth-server.authorize", "grant.created.v1")
			edit(&b, &f, &life)
			if oauthIssuerFactorConsumer(b, f, life) {
				t.Fatal("unrelated Work acquired issuer factor authority")
			}
		})
	}
}

func TestOAuthIssuerSessionFactorRetainsOriginalFactor(t *testing.T) {
	for _, method := range []string{"totp", "otp", "security-key"} {
		record := passwordMFALocaleFactorSession(t, method, "BgYGBgYGBgYGBgYGBgYGBg", 7, 9)
		s, factor, err := oauthIssuerSessionFactor(record)
		if err != nil || s.UserID != "user-a" || factor.Method != method || factor.FactorID != "BgYGBgYGBgYGBgYGBgYGBg" || factor.EnrollmentVersion != 7 || factor.FactorAuthorityVersion != 9 {
			t.Fatal(method, "lost its original factor expectations", err)
		}
	}
}

func TestOAuthIssuerSessionFactorRejectsUnsupportedRecords(t *testing.T) {
	password := passwordMFALocaleFactorSession(t, "totp", "BgYGBgYGBgYGBgYGBgYGBg", 7, 9)
	passwordSpec, _ := password.Bindings()
	passwordSpec.Authentication.Proof.Purpose = "session-issue"
	passwordVector, _ := passwordSpec.Authority.Bindings()
	passwordVector.Factor = session.OptionalAuthorityBinding{}
	passwordSpec.Authority, _ = session.NewAuthoritySnapshot(passwordVector)
	singleFactor, err := session.NewSession(passwordSpec)
	if err != nil {
		t.Fatal(err)
	}
	record := passwordMFALocaleFactorSession(t, "totp", "BgYGBgYGBgYGBgYGBgYGBg", 7, 9)
	s, _ := record.Bindings()
	vector, _ := s.Authority.Bindings()
	vector.Factor.Binding.ScopeKey = "other-factor-owner"
	s.Authority, _ = session.NewAuthoritySnapshot(vector)
	foreign, err := session.NewSessionWithPasswordMFA(s, record.MFAAuthentication())
	if err != nil {
		t.Fatal(err)
	}
	for name, record := range map[string]session.Session{
		"zero":          {},
		"password only": singleFactor,
		"passkey":       passkeyFactorSession(t),
		"passkey MFA":   completedPasskeyFactorSession(t, "BgYGBgYGBgYGBgYGBgYGBg"),
		"foreign scope": foreign,
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := oauthIssuerSessionFactor(record); err == nil {
				t.Fatal("unsupported session entered the issuer factor fence")
			}
		})
	}
}

func TestOAuthIssuerSessionFactorsRequireRegisteredWork(t *testing.T) {
	record := passwordMFALocaleFactorSession(t, "totp", "BgYGBgYGBgYGBgYGBgYGBg", 7, 9)
	//glippy:ignore nil-context -- a nil context must deny rather than panic.
	if err := RequireOAuthIssuerSessionFactors(nil, kernel.Work{}, nil, record); err == nil {
		t.Fatal("nil context admitted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := RequireOAuthIssuerSessionFactors(ctx, kernel.Work{}, nil, record); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation lost", err)
	}
	if err := RequireOAuthIssuerSessionFactors(t.Context(), kernel.Work{}, nil, record); err == nil {
		t.Fatal("unregistered Work admitted")
	}
	recovery := passwordMFALocaleFactorSession(t, "recovery-code", "BgYGBgYGBgYGBgYGBgYGBg", 7, 9)
	if err := RequireOAuthIssuerSessionFactors(t.Context(), kernel.Work{}, nil, recovery); err == nil {
		t.Fatal("recovery-code session admitted")
	}
}
