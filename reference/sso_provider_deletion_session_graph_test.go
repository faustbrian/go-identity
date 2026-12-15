package reference

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func deletionSessionGraphSelection(t *testing.T) StoreConfiguration {
	t.Helper()
	c, deletion := providerDeletionSelectionConfiguration()
	signing, _, _ := deletionSessionSelection(t)
	deletion.Session, deletion.SessionProviderID = signing, "provider-a"
	c.SSOProviderDeletion = deletion
	c.EnterpriseOIDC = &EnterpriseOIDCConfiguration{Login: ssopg.ProviderLoginConfig{TenantID: deletion.TenantID,
		Profiles: []ssopg.StaticOIDCLoginProfile{{OrganizationID: "org-a", ProviderID: "provider-a"}}}}
	return c
}

func TestSSOProviderDeletionSessionGraphSelectionHasNoImplicitSource(t *testing.T) {
	if handle, err := (FeatureSet{}).SSOProviderDeletionSession(); handle != nil || !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("default graph exposed a session continuation", err)
	}
	c := deletionSessionGraphSelection(t)
	if err := validateSSOProviderDeletionSelection(c, c.SSOProviderDeletion); err != nil {
		t.Fatal("exact original SP graph was rejected", err)
	}
	for _, missing := range []string{"enterprise-owner", "provider", "tenant", "organization", "signer", "signer-version", "signer-key", "original-profile"} {
		t.Run(missing, func(t *testing.T) {
			c := deletionSessionGraphSelection(t)
			switch missing {
			case "enterprise-owner":
				c.EnterpriseOIDC = nil
			case "provider":
				c.SSOProviderDeletion.SessionProviderID = "other-provider"
			case "tenant":
				c.EnterpriseOIDC.Login.TenantID = "other-tenant"
			case "organization":
				c.EnterpriseOIDC.Login.Profiles[0].OrganizationID = "other-org"
			case "signer":
				c.SSOProviderDeletion.Session = nil
			case "signer-version":
				c.SSOProviderDeletion.Session.CurrentKeyVersion = 0
			case "signer-key":
				delete(c.SSOProviderDeletion.Session.Keys, 7)
			case "original-profile":
				c.EnterpriseOIDC.Login.Profiles = nil
			}
			if err := validateSSOProviderDeletionSelection(c, c.SSOProviderDeletion); !errors.As(err, new(identity.InvalidInputError)) {
				t.Fatal("explicit session selection silently lost original scope or signing authority", err)
			}
		})
	}
	state := &storeState{}
	if err := state.composeFeatureStores(StoreConfiguration{SSOProviderDeletion: c.SSOProviderDeletion}, ReferenceDependencies{}); err == nil || state.features != nil {
		t.Fatal("session selection disappeared when the base graph was missing")
	}
}

func TestSSOProviderDeletionSessionGraphSnapshotsSigningCustody(t *testing.T) {
	c := deletionSessionGraphSelection(t)
	snapshot := snapshotSSOProviderDeletionConfiguration(c.SSOProviderDeletion)
	key := snapshot.Session.Keys[7]
	c.SSOProviderDeletion.Session.CurrentKeyVersion = 9
	delete(c.SSOProviderDeletion.Session.Keys, 7)
	c.SSOProviderDeletion.SessionProviderID = "other-provider"
	if snapshot.Session == c.SSOProviderDeletion.Session || snapshot.Session.CurrentKeyVersion != 7 || snapshot.Session.Keys[7] != key || snapshot.SessionProviderID != "provider-a" {
		t.Fatal("caller changed frozen browser session profile or signing custody")
	}
}

func TestSSOProviderDeletionSessionGraphUsesExactComposedSPStart(t *testing.T) {
	c := deletionSessionGraphSelection(t)
	owner := &ssoProviderDeletionState{scope: snapshotSSOProviderDeletionConfiguration(c.SSOProviderDeletion)}
	original := &ssopg.ProviderLoginService{}
	oidc := &enterpriseOIDCState{start: original, tenant: "tenant-a", profile: c.EnterpriseOIDC.Login.Profiles[0]}
	selected, err := composeSSOProviderDeletionSessionGraph(c, owner, oidc, nil)
	if err != nil || selected == nil || selected.login != original || selected.owner != owner {
		t.Fatal("session graph reconstructed rather than retained its original SP owner", err)
	}
	if selected, err := composeSSOProviderDeletionSessionGraph(c, owner, nil, nil); selected != nil || !errors.As(err, new(identity.InvalidInputError)) {
		t.Fatal("missing composed original SP owner silently disabled continuation", err)
	}
}
