package reference

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	ssohttp "github.com/faustbrian/go-identity/http/sso"
	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

type selectionOnlyProviderDeleteAuthorization struct{}

func (*selectionOnlyProviderDeleteAuthorization) ObserveProviderDeleteAuthorization(context.Context, authorization.DecisionContext, uint64) (ssopg.ProviderDeleteAuthorizationEvidence, error) {
	panic("configuration selection must not evaluate deletion authority")
}

func providerDeletionSelectionConfiguration() (StoreConfiguration, *SSOProviderDeletionConfiguration) {
	c := StoreConfiguration{Session: &SessionConfiguration{}, OTP: &OTPSendConfiguration{}, PasswordSignin: &PasswordSigninConfiguration{}, Organization: &OrganizationConfiguration{}}
	c.PasswordSignin.Native.Transport = password.CookieSignin
	// These are selection-only fixtures, not runtime acknowledgements or proof
	// that the corresponding native consumers completed deletion.
	contracts := make(map[string]kernel.StatusConsumerContract)
	for _, owner := range []string{"sso", "identity/session", "identity/session/valkey", "organization", "scim", "scim/organization", "authorization", "authorization/valkey", "audit"} {
		contracts[owner] = kernel.StatusConsumerContract{Version: 1, Fingerprint: [32]byte{1}}
	}
	n := &SSOProviderDeletionConfiguration{TenantID: "tenant-a", OrganizationID: "org-a", PolicyID: "provider-deletion", KeyReference: "envelope", Deletion: ssopg.ProviderDeletionConfig{Authorization: &selectionOnlyProviderDeleteAuthorization{}, ConsumerContracts: contracts, MaximumCascadeDuration: time.Hour}}
	return c, n
}

func TestSSOProviderDeletionSelection(t *testing.T) {
	c, n := providerDeletionSelectionConfiguration()
	if err := validateSSOProviderDeletionSelection(c, n); err != nil {
		t.Fatal("finite native deletion required an unrelated feature", err)
	}
	state, err := composeSSOProviderDeletion(StoreConfiguration{}, nil, ReferenceDependencies{}, nil, nil, nil)
	if err != nil || state != nil {
		t.Fatal("unselected deletion acquired resources", err)
	}
	for _, missing := range []string{"session", "request-custody", "password-profile", "organization", "authority", "typed-nil-authority", "tenant", "organization-id", "policy-id", "envelope-key", "duration", "duration precision", "contract", "fingerprint", "extra contract", "cookie-transport", "discovery-profile", "workload-profile", "standalone-passkey"} {
		t.Run(missing, func(t *testing.T) {
			c, n := providerDeletionSelectionConfiguration()
			switch missing {
			case "session":
				c.Session = nil
			case "request-custody":
				c.OTP = nil
			case "password-profile":
				c.PasswordSignin = nil
			case "organization":
				c.Organization = nil
			case "authority":
				n.Deletion.Authorization = nil
			case "typed-nil-authority":
				n.Deletion.Authorization = (*selectionOnlyProviderDeleteAuthorization)(nil)
			case "tenant":
				n.TenantID = ""
			case "organization-id":
				n.OrganizationID = ""
			case "policy-id":
				n.PolicyID = ""
			case "envelope-key":
				n.KeyReference = ""
			case "duration":
				n.Deletion.MaximumCascadeDuration = 0
			case "duration precision":
				n.Deletion.MaximumCascadeDuration = time.Hour + time.Nanosecond
			case "contract":
				delete(n.Deletion.ConsumerContracts, "audit")
			case "fingerprint":
				n.Deletion.ConsumerContracts["audit"] = kernel.StatusConsumerContract{Version: 1}
			case "extra contract":
				n.Deletion.ConsumerContracts["unselected"] = kernel.StatusConsumerContract{Version: 1, Fingerprint: [32]byte{1}}
			case "cookie-transport":
				c.PasswordSignin.Native.Transport = password.BearerSignin
			case "discovery-profile":
				c.ProviderDiscovery = &ProviderDiscoveryConfiguration{}
			case "workload-profile":
				c.OAuthWorkload = &OAuthWorkloadConfiguration{}
			case "standalone-passkey":
				c.Passkey = &PasskeyConfiguration{Standalone: &PasskeyStandaloneConfiguration{}}
			}
			if err := validateSSOProviderDeletionSelection(c, n); err == nil {
				t.Fatal("incomplete or incompatible native deletion selection accepted")
			}
		})
	}
}

func TestSSOProviderDeletionRejectsForeignBrowserBeforeNativeAccess(t *testing.T) {
	_, scope := providerDeletionSelectionConfiguration()
	s := &ssoProviderDeletionState{scope: *scope}
	for _, browser := range []ssohttp.ProviderDeleteBrowser{{TenantID: "foreign", Network: netip.MustParseAddr("127.0.0.1")}, {TenantID: "tenant-a"}} {
		out, err := s.DeleteProvider(t.Context(), browser, sso.ProviderDeleteRequest{})
		if !errors.Is(err, sso.ErrForbidden) || !reflect.DeepEqual(out, sso.ProviderDeleteResult{}) {
			t.Fatal("foreign or unmapped browser reached native deletion", err)
		}
	}
	var absent *ssoProviderDeletionState
	if _, err := absent.DeleteProvider(t.Context(), ssohttp.ProviderDeleteBrowser{}, sso.ProviderDeleteRequest{}); !errors.Is(err, sso.ErrForbidden) {
		t.Fatal("nil deletion state was usable")
	}
}

func TestSSOProviderDeletionSnapshotsOriginalConsumerContracts(t *testing.T) {
	_, scope := providerDeletionSelectionConfiguration()
	snapshot := snapshotSSOProviderDeletionConfiguration(scope)
	original := snapshot.Deletion.ConsumerContracts["audit"]
	scope.OrganizationID = "other"
	scope.Deletion.ConsumerContracts["audit"] = kernel.StatusConsumerContract{Version: 2, Fingerprint: [32]byte{2}}
	delete(scope.Deletion.ConsumerContracts, "sso")
	if snapshot.OrganizationID != "org-a" || snapshot.Deletion.ConsumerContracts["audit"] != original || len(snapshot.Deletion.ConsumerContracts) != 9 {
		t.Fatal("caller edits changed retained native deletion scope or consumer manifest")
	}
	if _, err := json.Marshal(snapshot); !errors.Is(err, sso.ErrSensitiveSerialization) {
		t.Fatal("serialized deletion configuration")
	}
	if fmt.Sprintf("%#v", snapshot) != "reference.SSOProviderDeletionConfiguration(redacted)" {
		t.Fatal("formatted deletion configuration")
	}
}
