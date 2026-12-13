package mfapostgres

import (
	"context"
	"encoding/base64"
	"errors"
	"math"
	"testing"

	auth "github.com/faustbrian/go-authentication/v2"
	authproof "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	primitive "github.com/faustbrian/go-password/v2"
)

func firstPasswordFactorFixture(t *testing.T) (identity.FeatureCommandSpec, kernel.FeatureRegistration) {
	t.Helper()
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	op := identity.FeatureOperation{Owner: "identity/password", OperationID: "identity.password.set", SchemaID: "password-set", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	spec := identity.FeatureCommandSpec{Binding: identity.CommandBinding{CommandID: id, TenantID: "tenant", UserID: "user", ActorKind: authorization.SubjectUser, ActorID: "user", RecordID: "first-password", OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: 1, PolicyID: "policy", PolicyVersion: 1, CorrelationID: string(id)}, Operation: op, Fields: []identity.FeatureField{{Name: "password.factor-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 7}}}}
	registration := kernel.FeatureRegistration{Contributor: kernel.ContributorDescriptor{Owner: "identity/password/postgres", ContractID: "identity.password", Version: 1}, Operation: op}
	return spec, registration
}

func firstPasswordFactorCommand(t *testing.T, spec identity.FeatureCommandSpec) identity.Command {
	t.Helper()
	hash, err := primitive.ParseEncodedHash("$argon2id$v=19$m=8,t=1,p=1$c3ludGhldGljLXNhbHQ$c3ludGhldGljLWRpZ2VzdC1vbmx5", primitive.Limits{EncodedHashBytes: 16384, MemoryKiB: 8, Argon2Time: 1, Parallelism: 1, SaltBytes: 64, OutputBytes: 64})
	if err != nil {
		t.Fatal(err)
	}
	code, err := authproof.NewOneTimeCode("193847")
	if err != nil {
		t.Fatal(err)
	}
	bearer := auth.NewBearerCredential(base64.RawURLEncoding.EncodeToString(make([]byte, 32)))
	command, err := identity.NewFeaturePasswordFirstSetCommand(spec, hash, code, bearer)
	if err != nil {
		t.Fatal(err)
	}
	return command
}

func TestFirstPasswordFactorScopeConservesFrozenOriginalGeneration(t *testing.T) {
	spec, registration := firstPasswordFactorFixture(t)
	command := firstPasswordFactorCommand(t, spec)
	spec.Fields[0].Value.Uint64 = 8
	projection, ok := command.PasswordFirstSetFeature()
	if !ok {
		t.Fatal("original dedicated first-password custody denied")
	}
	projection.Fields[0].Value.Uint64 = 9
	retained, _ := command.PasswordFirstSetFeature()
	if _, err := firstPasswordFactorSubject(retained, retained.Binding, registration, 7); err != nil {
		t.Fatal("original frozen factor epoch changed", err)
	}
	for _, replacement := range []uint64{0, 8, 9} {
		if _, err := firstPasswordFactorSubject(retained, retained.Binding, registration, replacement); err == nil {
			t.Fatalf("unfrozen factor epoch %d admitted", replacement)
		}
	}
}

func TestFirstPasswordFactorScopeRequiresExactNativeSelfUser(t *testing.T) {
	spec, registration := firstPasswordFactorFixture(t)
	for _, version := range []uint64{1, 7, math.MaxUint64} {
		spec.Fields[0].Value.Uint64 = version
		user, err := firstPasswordFactorSubject(spec, spec.Binding, registration, version)
		if err != nil || user != spec.Binding.UserID {
			t.Fatalf("exact original factor generation %d denied: user=%q err=%v", version, user, err)
		}
	}
}

func TestFirstPasswordFactorScopeRejectsSubstitutedOwnerActionAndSubject(t *testing.T) {
	for _, mode := range []string{"zero-version", "changed-version", "missing-version", "version-kind", "unknown-factor-field", "duplicate-version", "foreign-owner", "foreign-contract", "contract-version", "operation-owner", "other-action", "other-schema", "schema-version", "record-omitted", "anonymous-subject", "foreign-actor", "service-actor", "invocation-tenant", "invocation-user", "invocation-record", "invocation-operation", "invalid-binding", "empty-spec"} {
		t.Run(mode, func(t *testing.T) {
			spec, registration := firstPasswordFactorFixture(t)
			version := uint64(7)
			switch mode {
			case "zero-version":
				version = 0
			case "changed-version":
				version++
			case "missing-version":
				spec.Fields = nil
			case "version-kind":
				spec.Fields[0].Value = identity.FeatureValue{Kind: identity.FeatureText, Text: "7"}
			case "unknown-factor-field":
				spec.Fields = append(spec.Fields, identity.FeatureField{Name: "password.factor-current-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 7}})
			case "duplicate-version":
				spec.Fields = append(spec.Fields, spec.Fields[0])
			case "foreign-owner":
				registration.Contributor.Owner = "identity/otp/postgres"
			case "foreign-contract":
				registration.Contributor.ContractID = "identity.otp.store"
			case "contract-version":
				registration.Contributor.Version++
			case "operation-owner":
				spec.Operation.Owner = "identity/otp"
			case "other-action":
				spec.Operation.OperationID = "identity.password.change"
				spec.Binding.OperationID = spec.Operation.OperationID
			case "other-schema":
				spec.Operation.SchemaID = "password-set.managed-v1"
				spec.Binding.SchemaID = spec.Operation.SchemaID
			case "schema-version":
				spec.Operation.SchemaVersion++
				spec.Binding.SchemaVersion++
			case "record-omitted":
				spec.Operation.RecordRequirement = identity.FeatureRecordOmitted
				spec.Binding.RecordID = ""
			case "anonymous-subject":
				spec.Operation.SubjectRequirement = identity.FeatureSubjectAnonymousFlow
				spec.Binding.UserID, spec.Binding.AnonymousFlowID = "", "flow"
			case "foreign-actor":
				spec.Binding.ActorID = "another-user"
			case "service-actor":
				spec.Binding.ActorKind = authorization.SubjectServiceAccount
			case "invalid-binding":
				spec.Binding.RecordID = ""
			case "empty-spec":
				spec = identity.FeatureCommandSpec{}
			}
			if mode == "operation-owner" || mode == "other-action" || mode == "other-schema" || mode == "schema-version" || mode == "record-omitted" || mode == "anonymous-subject" {
				registration.Operation = spec.Operation
			}
			binding := spec.Binding
			switch mode {
			case "invocation-tenant":
				binding.TenantID = "another-tenant"
			case "invocation-user":
				binding.UserID = "another-user"
			case "invocation-record":
				binding.RecordID = "another-password"
			case "invocation-operation":
				registration.Operation.OperationID = "identity.password.change"
			}
			if user, err := firstPasswordFactorSubject(spec, binding, registration, version); err == nil || user != "" {
				t.Fatal("foreign first-password factor scope admitted")
			}
		})
	}
}

func TestFirstPasswordFactorFenceRejectsMissingAndCancelledInvocation(t *testing.T) {
	for _, ctx := range []context.Context{nil, context.Background()} {
		if state, err := RequireFirstPasswordFactors(ctx, kernel.Work{}, nil, identity.Command{}, 7); err == nil || state.Version() != 0 {
			t.Fatal("absent native invocation inferred known-empty factor authority")
		}
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := RequireFirstPasswordFactors(cancelled, kernel.Work{}, &firstPasswordFactorUnavailableOwner{}, identity.Command{}, 7); !errors.Is(err, context.Canceled) {
		t.Fatal("caller cancellation was replaced with factor admission", err)
	}
}

type firstPasswordFactorUnavailableOwner struct{}

func (*firstPasswordFactorUnavailableOwner) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "identity/password/postgres", ContractID: "identity.password", Version: 1}
}
func (*firstPasswordFactorUnavailableOwner) FeatureOperations() []identity.FeatureOperation {
	return nil
}
func (*firstPasswordFactorUnavailableOwner) ValidateFeatureCommand(identity.Command, kernel.CommandPlan) error {
	return identity.ForbiddenError{}
}
func (*firstPasswordFactorUnavailableOwner) ApplyFeature(context.Context, kernel.Work, identity.Command) (identity.FeatureReceipt, error) {
	return identity.FeatureReceipt{}, identity.ForbiddenError{}
}
func (*firstPasswordFactorUnavailableOwner) CheckFeatureCommit(context.Context, kernel.Work, identity.Command) error {
	return identity.ForbiddenError{}
}
func (*firstPasswordFactorUnavailableOwner) RecoverParticipant(context.Context, kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	return kernel.RecoveryUnknown, identity.ForbiddenError{}
}
