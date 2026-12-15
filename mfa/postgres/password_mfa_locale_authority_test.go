package mfapostgres

import (
	"context"
	"errors"
	"testing"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

func passwordMFALocaleFactorSession(t testing.TB, method, factorID string, enrollment, authority uint64) session.Session {
	t.Helper()
	base := completedPasskeyFactorSession(t, factorID)
	s, _ := base.Bindings()
	s.Authentication.Proof.Method = "password"
	s.Authentication.Proof.Purpose = session.PasswordMFAPrimaryPurpose
	s.Authentication.Proof.Assurance = auth.AssuranceSingleFactor
	vector, _ := s.Authority.Bindings()
	vector.Passkey = session.OptionalAuthorityBinding{}
	vector.Factor.Binding.Version = authority
	var err error
	s.Authority, err = session.NewAuthoritySnapshot(vector)
	if err != nil {
		t.Fatal(err)
	}
	m, _ := base.MFAAuthentication().Bindings()
	m.Method, m.EnrollmentVersion, m.FactorAuthorityVersion = method, enrollment, authority
	if method == "recovery-code" {
		m.RecoverySetID, m.RecoverySetVersion = "BwcHBwcHBwcHBwcHBwcHBw", 2
	}
	factor, err := session.NewMFAAuthentication(m)
	if err != nil {
		t.Fatal(err)
	}
	record, err := session.NewSessionWithPasswordMFA(s, factor)
	if err != nil {
		t.Fatal(err)
	}
	return record
}

func passwordMFALocaleFactorScope() (identity.CommandBinding, kernel.FeatureRegistration, kernel.LifecyclePlan) {
	f := kernel.FeatureRegistration{
		Contributor: kernel.ContributorDescriptor{Owner: "identity/i18n/postgres", ContractID: "identity.i18n.preference", Version: 1},
		Operation: identity.FeatureOperation{Owner: "identity/i18n", OperationID: "identity.i18n.set",
			SchemaID: "identity.i18n.preference.native-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired},
	}
	b := identity.CommandBinding{CommandID: "AAAAAAAAAAAAAAAAAAAAAQ", TenantID: "tenant-a", UserID: "user-a",
		ActorID: "user-a", ActorKind: authorization.SubjectUser, OperationID: f.Operation.OperationID,
		SchemaID: f.Operation.SchemaID, SchemaVersion: f.Operation.SchemaVersion, RecordID: "user-a",
		PolicyID: "locale-policy", PolicyVersion: 1, CorrelationID: "AAAAAAAAAAAAAAAAAAAAAQ"}
	return b, f, kernel.LifecyclePlan{EventType: "identity.i18n.preference.updated.v1", BeforeVersion: 4, AfterVersion: 5}
}

func TestMFAPasswordLocaleFactorScopeRetainsOriginalFactor(t *testing.T) {
	record := passwordMFALocaleFactorSession(t, "totp", "BgYGBgYGBgYGBgYGBgYGBg", 7, 9)
	b, f, life := passwordMFALocaleFactorScope()
	for _, before := range []uint64{0, 4, ^uint64(0) - 1} {
		life.BeforeVersion, life.AfterVersion = before, before+1
		s, factor, err := passwordMFALocaleSessionFactorInput(record, b, f, life)
		if err != nil || s.UserID != b.UserID || factor.FactorID != "BgYGBgYGBgYGBgYGBgYGBg" || factor.EnrollmentVersion != 7 || factor.FactorAuthorityVersion != 9 || string(factor.PrimaryCommandID) != string(s.Authentication.Proof.ID) {
			t.Fatal("locale versions replaced original password/factor expectations", err)
		}
	}
}

func TestMFAPasswordLocaleFactorScopeRejectsOtherConsumers(t *testing.T) {
	record := passwordMFALocaleFactorSession(t, "totp", "BgYGBgYGBgYGBgYGBgYGBg", 7, 9)
	for name, edit := range map[string]func(*identity.CommandBinding, *kernel.FeatureRegistration, *kernel.LifecyclePlan){
		"tenant": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.TenantID = "other-tenant"
		},
		"user": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.UserID, b.RecordID = "other-user", "other-user"
		},
		"actor": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.ActorID = "other-user"
		},
		"actor kind": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.ActorKind = authorization.SubjectServiceAccount
		},
		"record": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.RecordID = "other-user"
		},
		"command": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.CommandID = ""
		},
		"binding operation": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.OperationID = "identity.i18n.get"
		},
		"operation owner": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Operation.Owner = "identity/session"
		},
		"operation": func(b *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Operation.OperationID = "identity.i18n.get"
			b.OperationID = f.Operation.OperationID
		},
		"schema": func(b *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Operation.SchemaID = "identity.i18n.resolve.native-v1"
			b.SchemaID = f.Operation.SchemaID
		},
		"schema version": func(b *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Operation.SchemaVersion, b.SchemaVersion = 2, 2
		},
		"record requirement": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Operation.RecordRequirement = identity.FeatureRecordOmitted
		},
		"version policy": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Operation.VersionPolicy = identity.FeatureVersionSnapshotImport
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
		"event": func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
			l.EventType = "session.created.v1"
		},
		"event index": func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
			l.EventIndex = 1
		},
		"nonsequential versions": func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
			l.AfterVersion = 6
		},
		"overflow": func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
			l.BeforeVersion, l.AfterVersion = ^uint64(0), 0
		},
	} {
		t.Run(name, func(t *testing.T) {
			b, f, life := passwordMFALocaleFactorScope()
			edit(&b, &f, &life)
			if _, _, err := passwordMFALocaleSessionFactorInput(record, b, f, life); err == nil {
				t.Fatal("unrelated consumer acquired original factor authority")
			}
		})
	}
}

func TestMFAPasswordLocaleFactorScopeRejectsUnsupportedRecords(t *testing.T) {
	b, f, life := passwordMFALocaleFactorScope()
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
	for name, record := range map[string]session.Session{
		"zero":              {},
		"password only":     singleFactor,
		"passkey":           passkeyFactorSession(t),
		"passkey MFA":       completedPasskeyFactorSession(t, "BgYGBgYGBgYGBgYGBgYGBg"),
		"password OTP":      passwordMFALocaleFactorSession(t, "otp", "BgYGBgYGBgYGBgYGBgYGBg", 7, 9),
		"password recovery": passwordMFALocaleFactorSession(t, "recovery-code", "BgYGBgYGBgYGBgYGBgYGBg", 7, 9),
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := passwordMFALocaleSessionFactorInput(record, b, f, life); err == nil {
				t.Fatal("unsupported primary or factor entered password/TOTP locale fence")
			}
		})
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
	if _, _, err := passwordMFALocaleSessionFactorInput(foreign, b, f, life); err == nil {
		t.Fatal("foreign factor scope was adopted")
	}
}

func TestMFAPasswordLocaleFactorRequiresRegisteredWork(t *testing.T) {
	record := passwordMFALocaleFactorSession(t, "totp", "BgYGBgYGBgYGBgYGBgYGBg", 7, 9)
	if err := RequireMFAPasswordLocaleSessionFactors(nil, kernel.Work{}, nil, record); err == nil {
		t.Fatal("nil context admitted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := RequireMFAPasswordLocaleSessionFactors(ctx, kernel.Work{}, nil, record); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation lost", err)
	}
	if err := RequireMFAPasswordLocaleSessionFactors(t.Context(), kernel.Work{}, nil, record); err == nil {
		t.Fatal("unregistered Work admitted")
	}
}
