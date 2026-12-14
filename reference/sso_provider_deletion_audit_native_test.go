package reference

import (
	"errors"
	"net/netip"
	"testing"

	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

type selectionOnlyAuditOperatorPolicy struct {
	selectionOnlyProviderDeleteAuthorization
}

func TestSSOProviderDeletionAuditNativeRejectsUnscopedOperator(t *testing.T) {
	_, scope := providerDeletionSelectionConfiguration()
	selected := &ssoProviderDeletionState{scope: snapshotSSOProviderDeletionConfiguration(scope)}
	policy := &selectionOnlyProviderDeleteAuthorization{}
	for _, boundary := range []string{"unselected", "foreign-tenant", "missing-tenant", "missing-network", "missing-policy", "typed-nil-policy"} {
		t.Run(boundary, func(t *testing.T) {
			state := selected
			authentication := organization.Authentication{TenantID: scope.TenantID}
			network := netip.MustParseAddr("127.0.0.1")
			var authorization ssopg.ProviderDeleteAuthorization = policy
			switch boundary {
			case "unselected":
				state = nil
			case "foreign-tenant":
				authentication.TenantID = "other-tenant"
			case "missing-tenant":
				authentication.TenantID = ""
			case "missing-network":
				network = netip.Addr{}
			case "missing-policy":
				authorization = nil
			case "typed-nil-policy":
				authorization = (*selectionOnlyProviderDeleteAuthorization)(nil)
			}
			operator, err := state.nativeAuditOperator(authentication, network, authorization, ssopg.ProviderDeletionAuditAcknowledgementConfig{})
			if !errors.Is(err, sso.ErrForbidden) || operator != nil {
				t.Fatal("unscoped or implicit-policy operator reached native audit composition", err)
			}
		})
	}
}

func TestSSOProviderDeletionAuditNativeConstructionPreservesBrowserScope(t *testing.T) {
	_, scope := providerDeletionSelectionConfiguration()
	selected := &ssoProviderDeletionState{scope: snapshotSSOProviderDeletionConfiguration(scope)}
	originalAuthorization := selected.scope.Deletion.Authorization
	originalContract := selected.scope.Deletion.ConsumerContracts["audit"]
	originalDeadline := selected.scope.Deletion.MaximumCascadeDuration
	operatorPolicy := &selectionOnlyAuditOperatorPolicy{}
	// An absent pool must remain a native construction failure. It must not
	// select ambient resources, evaluate policy, or rewrite browser admission.
	operator, err := selected.nativeAuditOperator(organization.Authentication{TenantID: scope.TenantID}, netip.MustParseAddr("127.0.0.1"), operatorPolicy, ssopg.ProviderDeletionAuditAcknowledgementConfig{})
	if !errors.Is(err, sso.ErrInvalidInput) || operator != nil {
		t.Fatal("native audit composition replaced absent native dependencies", err)
	}
	if selected.scope.TenantID != scope.TenantID || selected.scope.OrganizationID != scope.OrganizationID ||
		selected.scope.Deletion.Authorization != originalAuthorization || selected.scope.Deletion.ConsumerContracts["audit"] != originalContract ||
		selected.scope.Deletion.MaximumCascadeDuration != originalDeadline {
		t.Fatal("operator composition changed original browser scope, policy, contract or cascade deadline")
	}
}
