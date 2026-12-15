package postgres

import (
	"testing"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func TestOAuthAccountAccessTokenRequiresProtectedAuditWithoutMutation(t *testing.T) {
	operation := identity.FeatureOperation{
		Owner: "identity/oauth", OperationID: "identity.account.access-token",
		SchemaID: "identity.account.access-token.pg-v1", SchemaVersion: 1,
		SubjectRequirement: identity.FeatureSubjectUser, RecordRequirement: identity.FeatureRecordRequired,
		VersionPolicy: identity.FeatureVersionSequentialOrUnchanged,
	}
	registration := FeatureRegistration{
		Operation: operation,
		Contributor: ContributorDescriptor{
			Owner: "identity/oauth/postgres", ContractID: "identity.oauth.provider-access-token", Version: 1,
		},
	}
	binding := identity.CommandBinding{
		CommandID: "AAAAAAAAAAAAAAAAAAAABA", TenantID: "AAAAAAAAAAAAAAAAAAAAAg", UserID: "AAAAAAAAAAAAAAAAAAAABQ",
		ActorID: "AAAAAAAAAAAAAAAAAAAABQ", ActorKind: authorization.SubjectUser, RecordID: "provider-account",
		OperationID: operation.OperationID, SchemaID: operation.SchemaID, SchemaVersion: 1,
		PolicyID: "provider-policy", PolicyVersion: 3, CorrelationID: "AAAAAAAAAAAAAAAAAAAABA",
	}
	const auditAction = "identity.oauth.access_token_disclosed"
	plan := CommandPlan{
		Feature: &registration, SubjectType: "account", OAuthAccountAccessTokenGeneration: 7,
		Contributors: []ContributorDescriptor{
			{Owner: "identity/postgres", ContractID: "identity.domain", Version: 1},
			registration.Contributor,
			{Owner: "audit/postgres", ContractID: "identity.security_audit", Version: 1},
		},
		Audits: []AuditPlan{{
			EventType: auditAction, SchemaVersion: 1, RetentionClass: "protected",
			RetentionPolicyVersion: 1, Required: true, RequiredRecordCount: 1,
			MaxRecordBytes: 16384, MaxAggregateBytes: 16384,
			BindingDigest: securityAuditScopeDigest(binding, &operation, "account", binding.RecordID,
				audit.ActorHuman, "identity-feature-audit-binding-v1"),
		}},
	}
	fingerprint := [32]byte{1}
	wire, err := encodeFeaturePlan(binding, fingerprint, plan)
	if err != nil {
		t.Fatalf("the exact token read needs no lifecycle or outbox: %v", err)
	}
	retained, err := decodeFeaturePlan(binding, fingerprint, wire)
	if err != nil || retained.OAuthAccountAccessTokenGeneration != 7 || retained.Lifecycle != nil {
		t.Fatalf("the exact read did not retain the unchanged generation: %v", err)
	}
	spec := identity.FeatureCommandSpec{Binding: binding, Operation: operation, Fields: []identity.FeatureField{
		{Name: "account-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 2}},
		{Name: "social-link-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 3}},
		{Name: "vault-generation", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 7}},
		{Name: "refresh-policy", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "stored-only"}},
		{Name: "scope-digest", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: fingerprint[:]}},
	}}
	command, err := identity.NewFeatureCommand(spec)
	if err != nil {
		t.Fatal("construct the native command", err)
	}
	admitted := &admittedKernelPlan{feature: &registration, oauthAccountAccessTokenGeneration: 7}
	if err := validateFeatureCommand(oauthAccessTokenValidationPhase{}, command, admitted.snapshot()); err != nil {
		t.Fatalf("validation lost the originally authorized vault generation after admission: %v", err)
	}
	admitted.oauthAccountAccessTokenGeneration++
	if err := validateFeatureCommand(oauthAccessTokenValidationPhase{}, command, admitted.snapshot()); err == nil {
		t.Fatal("an unrelated vault generation authorized the existing command")
	}
	plan.OAuthAccountAccessTokenGeneration = 0
	if _, err := FeaturePlanDigest(binding, fingerprint, plan); err == nil {
		t.Fatal("an absent original vault generation was accepted")
	}
	plan.OAuthAccountAccessTokenGeneration = 7
	plan.Audits[0].RetentionClass = "standard"
	if _, err := FeaturePlanDigest(binding, fingerprint, plan); err == nil {
		t.Fatal("an ordinary audit was accepted for access token disclosure")
	}
}

type oauthAccessTokenValidationPhase struct{ FeatureCommitContributor }

func (oauthAccessTokenValidationPhase) ValidateFeatureCommand(identity.Command, CommandPlan) error {
	return nil
}
