package mfapostgres

import (
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

// The three session-owned consumers reach the security-key fence the same way
// they reach the TOTP fence; MFA management actions stay refused.
func TestSecurityKeyFenceAdmitsSessionOwnedConsumersOnly(t *testing.T) {
	binding := func(op identity.FeatureOperation, record string) identity.CommandBinding {
		return identity.CommandBinding{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: "tenant-a", UserID: "user-a", ActorID: "user-a", ActorKind: authorization.SubjectUser,
			OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, RecordID: record, PolicyID: "policy", PolicyVersion: 1, CorrelationID: "correlation"}
	}
	preference, ok := session.LastLoginMethodOptIn.Operation()
	if !ok {
		t.Fatal("no preference operation")
	}
	organization := identity.FeatureOperation{Owner: "organization", OperationID: "identity.organization.active-set", SchemaID: "organization-active-selection", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	logout := kernel.OAuthLogoutStartOperation()
	endSession := identity.FeatureOperation{Owner: "oauth-server/oidc", OperationID: "identity.oauth-server.end-session", SchemaID: "identity.oauth-server.end-session.native-rp-logout-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	admitted := []struct {
		name string
		b    identity.CommandBinding
		f    kernel.FeatureRegistration
		life kernel.LifecyclePlan
	}{
		{"last-login preference", binding(preference, ""), kernel.FeatureRegistration{Operation: preference, Contributor: kernel.ContributorDescriptor{Owner: "identity/session/postgres", ContractID: "session.last-login-method-preference", Version: 1}},
			kernel.LifecyclePlan{EventType: preference.OperationID + ".v1"}},
		{"organization selection", binding(organization, "session-a"), kernel.FeatureRegistration{Operation: organization, Contributor: kernel.ContributorDescriptor{Owner: "organization/postgres", ContractID: "organization.membership", Version: 1}},
			kernel.LifecyclePlan{EventType: "session.organization_changed.v1", BeforeVersion: 1, AfterVersion: 2}},
		{"OAuth logout start", binding(logout, "session-a"), kernel.FeatureRegistration{Operation: logout, Contributor: kernel.OAuthLogoutStartDescriptor()},
			kernel.LifecyclePlan{EventType: "session.revoked.v1", BeforeVersion: 1, AfterVersion: 2}}, {"OIDC end-session", binding(endSession, "session-a"), kernel.FeatureRegistration{Operation: endSession, Contributor: kernel.ContributorDescriptor{Owner: "oauth-server/postgres", ContractID: "identity.oauth-server", Version: 1}},
			kernel.LifecyclePlan{EventType: "session.revoked.v1", BeforeVersion: 1, AfterVersion: 2}},
	}
	disable := identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.disable", SchemaID: "mfa-disable", SchemaVersion: 1}
	management := kernel.FeatureRegistration{Operation: disable, Contributor: kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}}
	fences := []struct {
		name    string
		allowed func(identity.CommandBinding, kernel.FeatureRegistration, kernel.LifecyclePlan) bool
	}{{"TOTP", totpSessionFactorAllowed}, {"OTP", otpSessionOwnedFactorConsumer}, {"security key", securityKeySessionFactorAllowed}}
	for _, c := range admitted {
		if err := c.b.ValidateFor(c.f.Operation); err != nil {
			t.Fatal(c.name, "invalid fixture", err)
		}
		for _, fence := range fences {
			if !fence.allowed(c.b, c.f, c.life) {
				t.Fatal(c.name, "is not admitted to the", fence.name, "fence")
			}
		}
	}
	// MFA management: the OTP fence admits its selected disable action; the
	// security-key fence refuses every management action.
	if !otpSessionOwnedFactorConsumer(binding(disable, ""), management, kernel.LifecyclePlan{}) {
		t.Fatal("the OTP fence lost its selected disable action")
	}
	if securityKeySessionFactorAllowed(binding(disable, ""), management, kernel.LifecyclePlan{}) || sessionOwnedFactorConsumer(binding(disable, ""), management, kernel.LifecyclePlan{}) {
		t.Fatal("an MFA management action reached the security-key fence")
	}
}

// Any completed TOTP, OTP or security-key session may take a security-key
// step-up, so every session-factor fence admits exactly its two native
// operations at their own lifecycles and nothing near them.
func TestSessionFactorFencesAdmitSecurityKeyStepUp(t *testing.T) {
	binding := func(op identity.FeatureOperation, record string, actor identity.ActorID) identity.CommandBinding {
		return identity.CommandBinding{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: "tenant-a", UserID: "user-a", ActorID: actor, ActorKind: authorization.SubjectUser,
			OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, RecordID: record, PolicyID: "policy", PolicyVersion: 1, CorrelationID: "correlation"}
	}
	owner := kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}
	options, verify := securityKeyStepUpOperation(false), securityKeyStepUpOperation(true)
	challenge := kernel.LifecyclePlan{EventType: "mfa.security-key.step-up-challenge-created.v1"}
	verified := kernel.LifecyclePlan{EventType: "factor.verified.v1", BeforeVersion: 3, AfterVersion: 4}
	fences := []struct {
		name    string
		allowed func(identity.CommandBinding, kernel.FeatureRegistration, kernel.LifecyclePlan) bool
	}{{"TOTP", totpSessionFactorAllowed}, {"OTP", otpSessionOwnedFactorConsumer}, {"security key", securityKeySessionFactorAllowed}}
	rows := []struct {
		name  string
		b     identity.CommandBinding
		f     kernel.FeatureRegistration
		life  kernel.LifecyclePlan
		admit bool
	}{
		{"options", binding(options, "", "user-a"), kernel.FeatureRegistration{Operation: options, Contributor: owner}, challenge, true},
		{"verify", binding(verify, "factor-a", "user-a"), kernel.FeatureRegistration{Operation: verify, Contributor: owner}, verified, true},
		{"options moving a record", binding(options, "", "user-a"), kernel.FeatureRegistration{Operation: options, Contributor: owner}, kernel.LifecyclePlan{EventType: challenge.EventType, BeforeVersion: 1, AfterVersion: 2}, false},
		{"verify moving no record", binding(verify, "factor-a", "user-a"), kernel.FeatureRegistration{Operation: verify, Contributor: owner}, kernel.LifecyclePlan{EventType: verified.EventType}, false},
		{"verify skipping a version", binding(verify, "factor-a", "user-a"), kernel.FeatureRegistration{Operation: verify, Contributor: owner}, kernel.LifecyclePlan{EventType: verified.EventType, BeforeVersion: 3, AfterVersion: 5}, false},
		{"verify under the options event", binding(verify, "factor-a", "user-a"), kernel.FeatureRegistration{Operation: verify, Contributor: owner}, kernel.LifecyclePlan{EventType: challenge.EventType, BeforeVersion: 3, AfterVersion: 4}, false},
		{"another contributor", binding(options, "", "user-a"), kernel.FeatureRegistration{Operation: options, Contributor: kernel.ContributorDescriptor{Owner: "identity/session/postgres", ContractID: "identity.session.store", Version: 1}}, challenge, false},
		{"another actor", binding(options, "", "user-b"), kernel.FeatureRegistration{Operation: options, Contributor: owner}, challenge, false},
		{"binding of the other phase", binding(verify, "factor-a", "user-a"), kernel.FeatureRegistration{Operation: options, Contributor: owner}, challenge, false},
	}
	for _, row := range rows {
		for _, fence := range fences {
			if fence.allowed(row.b, row.f, row.life) != row.admit {
				t.Fatal(row.name, "admission at the", fence.name, "fence is not", row.admit)
			}
		}
	}
}

// The TOTP, OTP and security-key session fences admit the account holder's
// own security-key removal and disable under their exact operations, contributor, record
// and one-step factor.removed.v1 generation move, and nothing near it.
func TestSessionFactorFencesAdmitSecurityKeyRemoval(t *testing.T) {
	removal := securityKeyFactorUpdateOperation()
	binding := func(op identity.FeatureOperation, record string, actor identity.ActorID) identity.CommandBinding {
		return identity.CommandBinding{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: "tenant-a", UserID: "user-a", ActorID: actor, ActorKind: authorization.SubjectUser,
			OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, RecordID: record, PolicyID: "policy", PolicyVersion: 1, CorrelationID: "correlation"}
	}
	owner := kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}
	removed := kernel.LifecyclePlan{EventType: "factor.removed.v1", BeforeVersion: 3, AfterVersion: 4}
	fences := []struct {
		name    string
		allowed func(identity.CommandBinding, kernel.FeatureRegistration, kernel.LifecyclePlan) bool
	}{{"TOTP", totpSessionFactorAllowed}, {"OTP", otpSessionOwnedFactorConsumer}, {"security key", securityKeySessionFactorAllowed}}
	rows := []struct {
		name  string
		b     identity.CommandBinding
		f     kernel.FeatureRegistration
		life  kernel.LifecyclePlan
		admit bool
	}{
		{"removal", binding(removal, "user-a", "user-a"), kernel.FeatureRegistration{Operation: removal, Contributor: owner}, removed, true},
		{"another record", binding(removal, "factor-a", "user-a"), kernel.FeatureRegistration{Operation: removal, Contributor: owner}, removed, false},
		{"another actor", binding(removal, "user-a", "user-b"), kernel.FeatureRegistration{Operation: removal, Contributor: owner}, removed, false},
		{"another contributor", binding(removal, "user-a", "user-a"), kernel.FeatureRegistration{Operation: removal, Contributor: kernel.ContributorDescriptor{Owner: "identity/session/postgres", ContractID: "identity.session.store", Version: 1}}, removed, false},
		{"an update event", binding(removal, "user-a", "user-a"), kernel.FeatureRegistration{Operation: removal, Contributor: owner}, kernel.LifecyclePlan{EventType: "factor.updated.v1", BeforeVersion: 3, AfterVersion: 4}, false},
		{"moving no record", binding(removal, "user-a", "user-a"), kernel.FeatureRegistration{Operation: removal, Contributor: owner}, kernel.LifecyclePlan{EventType: removed.EventType}, false},
		{"skipping a version", binding(removal, "user-a", "user-a"), kernel.FeatureRegistration{Operation: removal, Contributor: owner}, kernel.LifecyclePlan{EventType: removed.EventType, BeforeVersion: 3, AfterVersion: 5}, false},
		{"disable", binding(securityKeyDisableOperation(), "user-a", "user-a"), kernel.FeatureRegistration{Operation: securityKeyDisableOperation(), Contributor: owner}, removed, true},
		{"another schema", binding(removal, "user-a", "user-a"), kernel.FeatureRegistration{Operation: identity.FeatureOperation{Owner: "identity/mfa", OperationID: removal.OperationID, SchemaID: "mfa-security-key-rename", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}, Contributor: owner}, removed, false},
	}
	for _, row := range rows {
		for _, fence := range fences {
			if fence.allowed(row.b, row.f, row.life) != row.admit {
				t.Fatal(row.name, "admission at the", fence.name, "fence is not", row.admit)
			}
		}
	}
}
