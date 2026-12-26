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

func organizationActorFactorFixture() (identity.CommandBinding, kernel.FeatureRegistration) {
	registration := kernel.FeatureRegistration{
		Contributor: kernel.ContributorDescriptor{Owner: "organization/postgres", ContractID: "organization.membership", Version: 1},
		Operation: identity.FeatureOperation{
			Owner: "organization", OperationID: "identity.organization.member.add",
			SchemaID: "organization-membership", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired,
		},
	}
	binding := identity.CommandBinding{
		CommandID: "AAAAAAAAAAAAAAAAAAAAAQ", TenantID: "tenant", UserID: "member",
		ActorID: "owner", ActorKind: authorization.SubjectUser, RecordID: "organization",
		OperationID: registration.Operation.OperationID, SchemaID: registration.Operation.SchemaID, SchemaVersion: 1,
		PolicyID: "organization", PolicyVersion: 1, CorrelationID: "add-member",
	}
	return binding, registration
}

func TestOrganizationActorTOTPScopeAdmitsTheActingUserOfNativeOrganizationWork(t *testing.T) {
	binding, registration := organizationActorFactorFixture()
	if err := binding.ValidateFor(registration.Operation); err != nil {
		t.Fatal("invalid organization fixture", err)
	}
	if !organizationActorTOTPScopeMatches(binding, registration, "owner") {
		t.Fatal("native membership Work denied its acting user")
	}
	invitation := registration
	invitation.Contributor.ContractID = "organization.invitation"
	if !organizationActorTOTPScopeMatches(binding, invitation, "owner") {
		t.Fatal("native invitation Work denied its acting user")
	}
	for _, actor := range []identity.UserID{"", "member", "other"} {
		if organizationActorTOTPScopeMatches(binding, registration, actor) {
			t.Fatal("a user other than the actor was admitted", actor)
		}
	}
}

func TestOrganizationActorTOTPScopeRejectsForeignScope(t *testing.T) {
	for name, alter := range map[string]func(*identity.CommandBinding, *kernel.FeatureRegistration){
		"foreign contributor": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration) {
			f.Contributor.Owner = "identity/apikey/postgres"
		},
		"foreign contract": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration) {
			f.Contributor.ContractID = "organization.selection"
		},
		"contributor version": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration) { f.Contributor.Version++ },
		"foreign operation owner": func(b *identity.CommandBinding, f *kernel.FeatureRegistration) {
			f.Operation.Owner = "identity/session"
		},
		"different operation": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration) {
			b.OperationID = "identity.organization.member.update"
		},
		"different schema": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration) { b.SchemaID = "organization-team" },
		"group actor": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration) {
			b.ActorKind = authorization.SubjectGroup
		},
	} {
		t.Run(name, func(t *testing.T) {
			binding, registration := organizationActorFactorFixture()
			alter(&binding, &registration)
			if organizationActorTOTPScopeMatches(binding, registration, "owner") {
				t.Fatal("foreign scope admitted")
			}
		})
	}
}

func TestOrganizationActorTOTPSessionFactorRejectsInvalidInputBeforeWork(t *testing.T) {
	expected := TOTPSessionFactorState{EnrollmentVersion: 1, AuthorityVersion: 1}
	//glippy:ignore nil-context -- this test proves a nil context is rejected.
	if err := RequireOrganizationActorTOTPSessionFactor(nil, kernel.Work{}, nil, "owner", "AAAAAAAAAAAAAAAAAAAAAQ", expected); err == nil {
		t.Fatal("nil context admitted")
	}
	for _, state := range []TOTPSessionFactorState{{AuthorityVersion: 1}, {EnrollmentVersion: 1}} {
		if err := RequireOrganizationActorTOTPSessionFactor(context.Background(), kernel.Work{}, nil, "owner", "AAAAAAAAAAAAAAAAAAAAAQ", state); err == nil {
			t.Fatal("zero generation admitted", state)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := RequireOrganizationActorTOTPSessionFactor(ctx, kernel.Work{}, nil, "owner", "AAAAAAAAAAAAAAAAAAAAAQ", expected); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled context not returned", err)
	}
}

func TestOrganizationActorPasskeySessionFactorsRejectInvalidInputBeforeWork(t *testing.T) {
	//glippy:ignore nil-context -- this test proves a nil context is rejected.
	if err := RequireOrganizationActorPasskeySessionFactors(nil, kernel.Work{}, nil, session.Session{}); err == nil {
		t.Fatal("nil context admitted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := RequireOrganizationActorPasskeySessionFactors(ctx, kernel.Work{}, nil, session.Session{}); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled context not returned", err)
	}
	if err := RequireOrganizationActorPasskeySessionFactors(context.Background(), kernel.Work{}, nil, session.Session{}); err == nil {
		t.Fatal("a non-passkey record reached Work")
	}
}

func TestOrganizationActorFactorScopeMatchesTheFenceScope(t *testing.T) {
	binding, registration := organizationActorFactorFixture()
	if !OrganizationActorFactorScope(binding, registration, "owner") || OrganizationActorFactorScope(binding, registration, "member") {
		t.Fatal("exported organization actor scope differs from the fence scope")
	}
}

func TestOrganizationActorSessionFactorRejectsOtherRecordsBeforeWork(t *testing.T) {
	otp := passwordMFALocaleFactorSession(t, "otp", "BgYGBgYGBgYGBgYGBgYGBg", 7, 9)
	//glippy:ignore nil-context -- this test proves a nil context is rejected.
	if err := RequireOrganizationActorSessionFactor(nil, kernel.Work{}, nil, otp); err == nil {
		t.Fatal("nil context admitted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := RequireOrganizationActorSessionFactor(ctx, kernel.Work{}, nil, otp); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled context not returned", err)
	}
	for name, record := range map[string]session.Session{
		"zero":          {},
		"passkey":       passkeyFactorSession(t),
		"passkey MFA":   completedPasskeyFactorSession(t, "BgYGBgYGBgYGBgYGBgYGBg"),
		"recovery code": passwordMFALocaleFactorSession(t, "recovery-code", "BgYGBgYGBgYGBgYGBgYGBg", 7, 9),
	} {
		if err := RequireOrganizationActorSessionFactor(context.Background(), kernel.Work{}, nil, record); err == nil || errors.Is(err, context.Canceled) {
			t.Fatal("unsupported session reached the organization actor fence", name, err)
		}
	}
	// Each admitted method still needs genuine organization Work: a zero Work
	// has no feature scope, so it denies before any query.
	for _, method := range []string{"totp", "otp", "security-key"} {
		record := passwordMFALocaleFactorSession(t, method, "BgYGBgYGBgYGBgYGBgYGBg", 7, 9)
		if err := RequireOrganizationActorSessionFactor(context.Background(), kernel.Work{}, nil, record); err == nil {
			t.Fatal("organization actor fence ran outside organization Work", method)
		}
	}
}
