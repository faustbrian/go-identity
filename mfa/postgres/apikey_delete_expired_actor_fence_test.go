package mfapostgres

import (
	"context"
	"errors"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func apiKeyDeleteExpiredActorFactorFixture() (identity.CommandBinding, kernel.FeatureRegistration, kernel.LifecyclePlan) {
	registration := kernel.FeatureRegistration{
		Contributor: kernel.ContributorDescriptor{Owner: "identity/apikey/postgres", ContractID: "identity.apikey", Version: 1},
		Operation: identity.FeatureOperation{
			Owner: "identity/apikey", OperationID: "identity.apikey.delete-expired",
			SchemaID: "apikey-delete-expired-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired,
		},
	}
	binding := identity.CommandBinding{
		CommandID: "AAAAAAAAAAAAAAAAAAAAAQ", TenantID: "tenant", UserID: "administrator",
		ActorID: "administrator", ActorKind: authorization.SubjectUser, RecordID: "AAAAAAAAAAAAAAAAAAAAAQ",
		OperationID: registration.Operation.OperationID, SchemaID: registration.Operation.SchemaID, SchemaVersion: 1,
		PolicyID: "administrator-policy", PolicyVersion: 1, CorrelationID: "expiry-batch",
	}
	return binding, registration, kernel.LifecyclePlan{EventType: "api_key.expired_deleted.v1", AfterVersion: 1}
}

func TestAPIKeyDeleteExpiredActorTOTPScopeAdmitsOnlyNativeAdministratorBatch(t *testing.T) {
	binding, registration, lifecycle := apiKeyDeleteExpiredActorFactorFixture()
	if err := binding.ValidateFor(registration.Operation); err != nil {
		t.Fatal("invalid expiry batch fixture", err)
	}
	if !apiKeyDeleteExpiredActorTOTPScopeMatches(binding, registration, lifecycle, "administrator") {
		t.Fatal("native expiry batch denied its original human actor")
	}
	for _, actor := range []identity.UserID{"", "key-owner", "other-administrator"} {
		t.Run(string(actor), func(t *testing.T) {
			if apiKeyDeleteExpiredActorTOTPScopeMatches(binding, registration, lifecycle, actor) {
				t.Fatal("another user's factor admitted for the batch actor")
			}
		})
	}
}

func TestAPIKeyDeleteExpiredActorTOTPScopeRejectsAlteredAndForeignScope(t *testing.T) {
	for name, alter := range map[string]func(*identity.CommandBinding, *kernel.FeatureRegistration, *kernel.LifecyclePlan){
		"foreign contributor": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Contributor.Owner = "identity/session/postgres"
		},
		"foreign contract": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Contributor.ContractID = "identity.session.store"
		},
		"foreign contributor version": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Contributor.Version++
		},
		"foreign operation owner": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Operation.Owner = "identity/session"
		},
		"self-only revoke": func(b *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.OperationID, f.Operation.OperationID = "identity.apikey.revoke", "identity.apikey.revoke"
		},
		"different binding operation": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.OperationID = "identity.apikey.update"
		},
		"different registered operation": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Operation.OperationID = "identity.apikey.update"
		},
		"schema alias": func(b *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.SchemaID, f.Operation.SchemaID = "apikey-delete-expired-v2", "apikey-delete-expired-v2"
		},
		"different binding schema": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.SchemaID = "apikey-revoke-v1"
		},
		"different registered schema": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Operation.SchemaID = "apikey-revoke-v1"
		},
		"schema version": func(b *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.SchemaVersion, f.Operation.SchemaVersion = 2, 2
		},
		"different binding schema version": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.SchemaVersion++
		},
		"different registered schema version": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Operation.SchemaVersion++
		},
		"record omitted": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Operation.RecordRequirement = identity.FeatureRecordOmitted
		},
		"anonymous subject": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Operation.SubjectRequirement = identity.FeatureSubjectAnonymousFlow
		},
		"different version policy": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Operation.VersionPolicy = identity.FeatureVersionSequentialOrUnchanged
		},
		"different bound user": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.UserID = "key-owner"
		},
		"different bound actor": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.ActorID = "key-owner"
		},
		"service actor": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.ActorKind = authorization.SubjectServiceAccount
		},
		"API key actor": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.ActorKind = authorization.SubjectAPIKey
		},
		"missing actor kind": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.ActorKind = ""
		},
		"missing tenant": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.TenantID = ""
		},
		"invalid tenant": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.TenantID = "tenant foreign"
		},
		"missing user": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.UserID = ""
		},
		"anonymous flow": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.AnonymousFlowID = "flow"
		},
		"missing record": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.RecordID = ""
		},
		"key record instead of command": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.RecordID = "api-key"
		},
		"actor record instead of command": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.RecordID = string(b.UserID)
		},
		"other batch command": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.CommandID = "AAAAAAAAAAAAAAAAAAAAAg"
		},
		"missing command": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.CommandID = ""
		},
		"noncanonical batch command": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.CommandID, b.RecordID = "batch", "batch"
		},
		"missing policy": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.PolicyID = ""
		},
		"missing policy version": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.PolicyVersion = 0
		},
		"missing correlation": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.CorrelationID = ""
		},
		"link command": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.LinkMode = 1
		},
		"absent lifecycle": func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
			*l = kernel.LifecyclePlan{}
		},
		"foreign lifecycle": func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
			l.EventType = "api_key.revoked.v1"
		},
		"different lifecycle index": func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
			l.EventIndex++
		},
		"existing batch predecessor": func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
			l.BeforeVersion = 1
		},
		"unchanged lifecycle": func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
			l.AfterVersion = 0
		},
		"skipped lifecycle": func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
			l.AfterVersion = 2
		},
	} {
		t.Run(name, func(t *testing.T) {
			binding, registration, lifecycle := apiKeyDeleteExpiredActorFactorFixture()
			alter(&binding, &registration, &lifecycle)
			if apiKeyDeleteExpiredActorTOTPScopeMatches(binding, registration, lifecycle, "administrator") {
				t.Fatal("altered or foreign scope acquired batch actor TOTP eligibility")
			}
		})
	}
}

func TestRequireAPIKeyDeleteExpiredActorTOTPSessionFactorRejectsAbsentAuthority(t *testing.T) {
	expected := TOTPSessionFactorState{EnrollmentVersion: 1, AuthorityVersion: 1}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := RequireAPIKeyDeleteExpiredActorTOTPSessionFactor(ctx, kernel.Work{}, nil, "administrator", "AAAAAAAAAAAAAAAAAAAAAg", expected); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled context = %v, want cancellation", err)
	}
	for _, tc := range []struct {
		name     string
		ctx      context.Context
		expected TOTPSessionFactorState
	}{
		{name: "nil context", expected: expected},
		{name: "missing enrollment", ctx: context.Background(), expected: TOTPSessionFactorState{AuthorityVersion: 1}},
		{name: "missing authority generation", ctx: context.Background(), expected: TOTPSessionFactorState{EnrollmentVersion: 1}},
		{name: "absent live Work", ctx: context.Background(), expected: expected},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := RequireAPIKeyDeleteExpiredActorTOTPSessionFactor(tc.ctx, kernel.Work{}, nil, "administrator", "AAAAAAAAAAAAAAAAAAAAAg", tc.expected)
			var invalid identity.InvalidInputError
			if !errors.As(err, &invalid) || invalid.Field != "factor_authority" {
				t.Fatalf("absent authority = %v, want invalid factor authority", err)
			}
		})
	}
}
