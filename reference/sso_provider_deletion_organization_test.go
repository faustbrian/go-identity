package reference

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func TestSSOProviderDeletionOrganizationSelection(t *testing.T) {
	if state, err := composeSSOProviderDeletionOrganization(nil, nil); state != nil || err != nil {
		t.Fatal("omitted organization consumer selected authority", err)
	}
	_, scope := providerDeletionSelectionConfiguration()
	owner := &ssoProviderDeletionState{scope: snapshotSSOProviderDeletionConfiguration(scope)}
	policy := &selectionOnlyDeletionAuditPolicy{operator: "organization"}
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(7, [32]byte{0x73})
	if err != nil {
		t.Fatal(err)
	}
	valid := SSOProviderDeletionOrganizationConfiguration{
		Authorization: policy,
		Signing: ssopg.ProviderDeletionOrganizationAcknowledgementConfig{
			CurrentKeyVersion: 7, Keys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{7: key},
		},
	}
	for _, invalid := range []struct {
		name   string
		change func(*SSOProviderDeletionOrganizationConfiguration, **ssoProviderDeletionState)
	}{
		{"missing deletion owner", func(_ *SSOProviderDeletionOrganizationConfiguration, o **ssoProviderDeletionState) { *o = nil }},
		{"typed nil authorization", func(c *SSOProviderDeletionOrganizationConfiguration, _ **ssoProviderDeletionState) {
			c.Authorization = (*selectionOnlyDeletionAuditPolicy)(nil)
		}},
		{"missing selected key", func(c *SSOProviderDeletionOrganizationConfiguration, _ **ssoProviderDeletionState) {
			c.Signing.CurrentKeyVersion = 8
		}},
		{"invalid retained key", func(c *SSOProviderDeletionOrganizationConfiguration, _ **ssoProviderDeletionState) {
			c.Signing.Keys[6] = identity.LifecycleAcknowledgementEvidenceKey{}
		}},
	} {
		t.Run(invalid.name, func(t *testing.T) {
			c, o := valid, owner
			c.Signing.Keys = map[uint32]identity.LifecycleAcknowledgementEvidenceKey{7: key}
			invalid.change(&c, &o)
			if state, err := composeSSOProviderDeletionOrganization(&c, o); state != nil || !errors.As(err, new(identity.InvalidInputError)) {
				t.Fatal("incomplete organization selection acquired authority", err)
			}
		})
	}
	selected, err := composeSSOProviderDeletionOrganization(&valid, owner)
	if err != nil || selected == nil || selected.owner != owner || selected.config.Authorization != policy {
		t.Fatal("explicit selection did not bind the original owner and configured policy", err)
	}
	delete(valid.Signing.Keys, 7)
	if selected.config.Signing.Keys[7] != key {
		t.Fatal("caller changed selected signing custody")
	}
}

func TestSSOProviderDeletionOrganizationUnavailableHandle(t *testing.T) {
	if h, err := (FeatureSet{}).SSOProviderDeletionOrganization(); h != nil || err == nil {
		t.Fatal("absent graph exposed the organization consumer", err)
	}
	var h *SSOProviderDeletionOrganizationService
	if out, err := h.Retire(t.Context(), SSOProviderDeletionOrganizationScope{}, 0, ""); err == nil || out.Command.Binding.CommandID != "" {
		t.Fatal("unavailable handle reported retirement", err)
	}
	if out, err := h.Observe(t.Context(), SSOProviderDeletionOrganizationScope{}); err == nil || out.Revision != 0 || out.Exhausted {
		t.Fatal("unavailable handle reported progress", err)
	}
	if out, err := h.Apply(t.Context(), SSOProviderDeletionOrganizationScope{}, ""); err == nil || out.Command.Binding.CommandID != "" || out.Acknowledgement.Valid() {
		t.Fatal("unavailable handle reported consumer application", err)
	}
}
