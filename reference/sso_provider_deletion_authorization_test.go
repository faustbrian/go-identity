package reference

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func TestSSOProviderDeletionAuthorizationSelection(t *testing.T) {
	if state, err := composeSSOProviderDeletionAuthorization(nil, nil); state != nil || err != nil {
		t.Fatal("omitted authorization application selected authority", err)
	}
	_, scope := providerDeletionSelectionConfiguration()
	owner := &ssoProviderDeletionOrganizationState{owner: &ssoProviderDeletionState{scope: snapshotSSOProviderDeletionConfiguration(scope)}}
	policy := &selectionOnlyDeletionAuditPolicy{operator: "authorization"}
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(7, [32]byte{0x75})
	if err != nil {
		t.Fatal(err)
	}
	valid := SSOProviderDeletionAuthorizationConfiguration{Authorization: policy,
		Signing: ssopg.ProviderDeletionAuthorizationAcknowledgementConfig{CurrentKeyVersion: 7,
			Keys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{7: key}}}
	for _, invalid := range []struct {
		name   string
		change func(*SSOProviderDeletionAuthorizationConfiguration, **ssoProviderDeletionOrganizationState)
	}{
		{"missing organization owner", func(_ *SSOProviderDeletionAuthorizationConfiguration, o **ssoProviderDeletionOrganizationState) {
			*o = nil
		}},
		{"missing deletion owner", func(_ *SSOProviderDeletionAuthorizationConfiguration, o **ssoProviderDeletionOrganizationState) {
			*o = &ssoProviderDeletionOrganizationState{}
		}},
		{"typed nil policy", func(c *SSOProviderDeletionAuthorizationConfiguration, _ **ssoProviderDeletionOrganizationState) {
			c.Authorization = (*selectionOnlyDeletionAuditPolicy)(nil)
		}},
		{"missing signer", func(c *SSOProviderDeletionAuthorizationConfiguration, _ **ssoProviderDeletionOrganizationState) {
			c.Signing.CurrentKeyVersion = 8
		}},
		{"invalid retained key", func(c *SSOProviderDeletionAuthorizationConfiguration, _ **ssoProviderDeletionOrganizationState) {
			c.Signing.Keys[6] = identity.LifecycleAcknowledgementEvidenceKey{}
		}},
	} {
		t.Run(invalid.name, func(t *testing.T) {
			c, o := valid, owner
			c.Signing.Keys = map[uint32]identity.LifecycleAcknowledgementEvidenceKey{7: key}
			invalid.change(&c, &o)
			if state, err := composeSSOProviderDeletionAuthorization(&c, o); state != nil || !errors.As(err, new(identity.InvalidInputError)) {
				t.Fatal("incomplete selection acquired authorization application", err)
			}
		})
	}
	selected, err := composeSSOProviderDeletionAuthorization(&valid, owner)
	if err != nil || selected == nil || selected.owner != owner || selected.config.Authorization != policy {
		t.Fatal("selection replaced native owner or policy", err)
	}
	delete(valid.Signing.Keys, 7)
	if selected.config.Signing.Keys[7] != key {
		t.Fatal("caller changed retained signing custody")
	}
}

func TestSSOProviderDeletionAuthorizationUnavailable(t *testing.T) {
	if h, err := (FeatureSet{}).SSOProviderDeletionAuthorization(); h != nil || err == nil {
		t.Fatal("absent graph exposed application", err)
	}
	var h *SSOProviderDeletionAuthorizationService
	if out, err := h.Apply(t.Context(), SSOProviderDeletionAuthorizationScope{}, ""); err == nil || out.Command.Binding.CommandID != "" || out.Acknowledgement.Valid() {
		t.Fatal("unavailable owner reported application", err)
	}
}
