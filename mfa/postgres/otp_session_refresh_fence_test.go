package mfapostgres

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

func passwordOTPRefreshFactorScope(t testing.TB, record session.Session) (identity.CommandBinding, kernel.FeatureRegistration, kernel.LifecyclePlan) {
	t.Helper()
	s, err := record.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	operation := session.RotateOperation()
	feature := kernel.FeatureRegistration{Contributor: kernel.ContributorDescriptor{Owner: "identity/session/postgres", ContractID: "identity.session.store", Version: 1}, Operation: operation}
	binding := identity.CommandBinding{CommandID: "CAgICAgICAgICAgICAgICA", TenantID: s.TenantID, UserID: s.UserID,
		ActorID: identity.ActorID(s.UserID), ActorKind: authorization.SubjectUser, RecordID: s.SessionID,
		OperationID: operation.OperationID, SchemaID: operation.SchemaID, SchemaVersion: operation.SchemaVersion,
		PolicyID: "session-policy", PolicyVersion: 1, CorrelationID: "rotation-a"}
	return binding, feature, kernel.LifecyclePlan{EventType: "session.rotated.v1", BeforeVersion: s.Version, AfterVersion: s.Version + 1}
}

func TestPasswordOTPSessionRefreshFactorRetainsOriginalEvidence(t *testing.T) {
	record := passwordMFALocaleFactorSession(t, "otp", "BgYGBgYGBgYGBgYGBgYGBg", 7, 9)
	wantSession, _ := record.Bindings()
	wantFactor, _ := record.MFAAuthentication().Bindings()
	binding, feature, life := passwordOTPRefreshFactorScope(t, record)
	gotSession, gotFactor, err := passwordOTPSessionRefreshFactorInput(record, binding, feature, life)
	if err != nil || !reflect.DeepEqual(gotSession, wantSession) || gotFactor != wantFactor {
		t.Fatal("refresh changed original password, factor, remember policy or historical times", err)
	}
	if nativeOTPSessionFactorConsumer(binding, feature) {
		t.Fatal("dedicated password/OTP refresh broadened the incumbent OTP action allowlist")
	}
}

func TestPasswordOTPSessionRefreshFactorRejectsChangedScope(t *testing.T) {
	record := passwordMFALocaleFactorSession(t, "otp", "BgYGBgYGBgYGBgYGBgYGBg", 7, 9)
	for name, edit := range map[string]func(*identity.CommandBinding, *kernel.FeatureRegistration, *kernel.LifecyclePlan){
		"tenant": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.TenantID = "other-tenant"
		},
		"user": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.UserID = "other-user"
		},
		"actor": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.ActorID = "other-user"
		},
		"service actor": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.ActorKind = authorization.SubjectServiceAccount
		},
		"record": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.RecordID = "other-session"
		},
		"missing record": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.RecordID = ""
		},
		"anonymous flow": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.AnonymousFlowID = "flow-a"
		},
		"invalid command": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.CommandID = "invalid"
		},
		"missing policy": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.PolicyVersion = 0
		},
		"link command": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.LinkMode = 1
		},
		"binding operation": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.OperationID = "identity.session.revoke-one"
		},
		"binding schema": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.SchemaID = "session-update"
		},
		"binding schema version": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.SchemaVersion = 2
		},
		"operation owner": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Operation.Owner = "identity/mfa"
		},
		"operation": func(b *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Operation.OperationID = "identity.session.update"
			b.OperationID = f.Operation.OperationID
		},
		"schema": func(b *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Operation.SchemaID = "session-update"
			b.SchemaID = f.Operation.SchemaID
		},
		"schema version": func(b *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Operation.SchemaVersion = 2
			b.SchemaVersion = 2
		},
		"record requirement": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Operation.RecordRequirement = identity.FeatureRecordOmitted
		},
		"subject requirement": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Operation.SubjectRequirement = identity.FeatureSubjectAnonymousFlow
		},
		"version policy": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Operation.VersionPolicy = identity.FeatureVersionSnapshotImport
		},
		"contributor": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Contributor.Owner = "identity/mfa/postgres"
		},
		"contributor contract": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Contributor.ContractID = "identity.mfa"
		},
		"contributor version": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Contributor.Version = 2
		},
		"event": func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
			l.EventType = "session.revoked.v1"
		},
		"event index": func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
			l.EventIndex = 1
		},
		"source version": func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
			l.BeforeVersion++
			l.AfterVersion++
		},
		"skipped version": func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
			l.AfterVersion++
		},
		"overflow": func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
			l.BeforeVersion = ^uint64(0)
			l.AfterVersion = 0
		},
	} {
		t.Run(name, func(t *testing.T) {
			binding, feature, life := passwordOTPRefreshFactorScope(t, record)
			edit(&binding, &feature, &life)
			if _, _, err := passwordOTPSessionRefreshFactorInput(record, binding, feature, life); err == nil {
				t.Fatal("changed native refresh scope acquired original OTP factor authority")
			}
		})
	}
}

func TestPasswordOTPSessionRefreshFactorRejectsOtherProfiles(t *testing.T) {
	password := passwordMFALocaleFactorSession(t, "otp", "BgYGBgYGBgYGBgYGBgYGBg", 7, 9)
	binding, feature, life := passwordOTPRefreshFactorScope(t, password)
	s, _ := password.Bindings()
	s.Authentication.Proof.Purpose = "session-issue"
	vector, _ := s.Authority.Bindings()
	vector.Factor = session.OptionalAuthorityBinding{}
	s.Authority, _ = session.NewAuthoritySnapshot(vector)
	single, err := session.NewSession(s)
	if err != nil {
		t.Fatal(err)
	}
	for name, record := range map[string]session.Session{
		"zero": {}, "password only": single, "passkey": passkeyFactorSession(t),
		"passkey MFA":       completedPasskeyFactorSession(t, "BgYGBgYGBgYGBgYGBgYGBg"),
		"password TOTP":     passwordMFALocaleFactorSession(t, "totp", "BgYGBgYGBgYGBgYGBgYGBg", 7, 9),
		"password recovery": passwordMFALocaleFactorSession(t, "recovery-code", "BgYGBgYGBgYGBgYGBgYGBg", 7, 9),
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := passwordOTPSessionRefreshFactorInput(record, binding, feature, life); err == nil {
				t.Fatal("unsupported primary or factor entered password/OTP refresh")
			}
		})
	}
	s, _ = password.Bindings()
	vector, _ = s.Authority.Bindings()
	vector.Factor.Binding.ScopeKey = "other-factor-owner"
	s.Authority, _ = session.NewAuthoritySnapshot(vector)
	foreign, err := session.NewSessionWithPasswordMFA(s, password.MFAAuthentication())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := passwordOTPSessionRefreshFactorInput(foreign, binding, feature, life); err == nil {
		t.Fatal("foreign factor scope was adopted")
	}
}

func TestPasswordOTPSessionRefreshFactorRequiresActualWork(t *testing.T) {
	record := passwordMFALocaleFactorSession(t, "otp", "BgYGBgYGBgYGBgYGBgYGBg", 7, 9)
	if err := RequirePasswordOTPSessionRefreshFactor(nil, kernel.Work{}, nil, record); err == nil {
		t.Fatal("nil context admitted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := RequirePasswordOTPSessionRefreshFactor(ctx, kernel.Work{}, nil, record); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation lost", err)
	}
	if err := RequirePasswordOTPSessionRefreshFactor(t.Context(), kernel.Work{}, nil, record); err == nil {
		t.Fatal("unregistered Work admitted")
	}
}
