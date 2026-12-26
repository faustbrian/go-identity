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
	totp := func(b identity.CommandBinding, f kernel.FeatureRegistration, l kernel.LifecyclePlan) bool {
		return nativeTOTPSessionFactorConsumer(b, f, l) || nativeTOTPMFAFactorConsumer(b, f) || auditExportSessionFactorConsumer(b, f, l)
	}
	fences := []struct {
		name    string
		allowed func(identity.CommandBinding, kernel.FeatureRegistration, kernel.LifecyclePlan) bool
	}{{"TOTP", totp}, {"OTP", otpSessionOwnedFactorConsumer}, {"security key", securityKeySessionFactorAllowed}}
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
	if securityKeySessionFactorAllowed(binding(disable, ""), management, kernel.LifecyclePlan{}) || sessionOwnedSecurityKeyFactorConsumer(binding(disable, ""), management, kernel.LifecyclePlan{}) {
		t.Fatal("an MFA management action reached the security-key fence")
	}
}
