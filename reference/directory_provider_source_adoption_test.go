package reference

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func TestDirectoryProviderSourceAdoptionRequiresExplicitValidatedSelection(t *testing.T) {
	t.Parallel()
	if service, err := (FeatureSet{}).DirectoryProviderSourceAdoption(); service != nil || !errors.As(err, new(identity.InvalidInputError)) {
		t.Fatal("zero graph exposed provider source adoption", err)
	}
	for _, test := range []struct {
		name  string
		state *storeState
	}{
		{name: "ordinary graph", state: &storeState{features: &featureState{composed: true}}},
		{name: "history without owner", state: &storeState{features: &featureState{composed: true, directoryProviderSourceAdoptionSchema: DirectoryRoleInventoryValidate}}},
		{name: "unselected phase", state: &storeState{features: &featureState{composed: true, directoryProviderSourceAdoption: &directoryProviderSourceAdoptionState{}}}},
		{name: "expansion", state: &storeState{features: &featureState{composed: true, directoryProviderSourceAdoption: &directoryProviderSourceAdoptionState{schema: DirectoryRoleInventoryExpand}}}},
		{name: "closed", state: &storeState{closed: true, features: &featureState{composed: true, directoryProviderSourceAdoption: &directoryProviderSourceAdoptionState{schema: DirectoryRoleInventoryValidate}}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if service, err := (FeatureSet{state: test.state}).DirectoryProviderSourceAdoption(); service != nil || !errors.As(err, new(identity.UnavailableError)) {
				t.Fatal("unselected or unavailable graph exposed adoption", err)
			}
		})
	}
	state := &storeState{features: &featureState{composed: true, directoryProviderSourceAdoption: &directoryProviderSourceAdoptionState{schema: DirectoryRoleInventoryValidate}}}
	if service, err := (FeatureSet{state: state}).DirectoryProviderSourceAdoption(); err != nil || service == nil {
		t.Fatal("explicit validated adoption selection did not expose a handle", err)
	}
}

func TestDirectoryProviderSourceAdoptionEnforcesGraphLifetime(t *testing.T) {
	t.Parallel()
	for _, service := range []*DirectoryProviderSourceAdoptionService{nil, {}} {
		got, err := service.Adopt(t.Context(), organization.Authentication{}, "127.0.0.1", ssopg.ProviderRoleSourceAdoptionRequest{})
		if got.Adopted || got.Completion.Binding.CommandID != "" || !errors.As(err, new(identity.InvalidInputError)) {
			t.Fatal("absent adoption handle disclosed a result", err)
		}
	}
	for _, closed := range []bool{false, true} {
		state := &storeState{closed: closed, features: &featureState{composed: true, directoryProviderSourceAdoption: &directoryProviderSourceAdoptionState{schema: DirectoryRoleInventoryValidate}}}
		service := &DirectoryProviderSourceAdoptionService{state: state}
		got, err := service.Adopt(t.Context(), organization.Authentication{}, "127.0.0.1", ssopg.ProviderRoleSourceAdoptionRequest{})
		if got.Adopted || got.Completion.Binding.CommandID != "" || !errors.As(err, new(identity.UnavailableError)) {
			t.Fatal("uninitialized or closed graph admitted adoption", err)
		}
	}
}

func TestDirectoryProviderSourceAdoptionBindsConfiguredTenantBeforeNativeAdmission(t *testing.T) {
	t.Parallel()
	state := &storeState{
		lifetime: context.Background(),
		tenants:  map[string]*tenantRecovery{"configured": {}, "other-configured": {}},
		features: &featureState{composed: true, ready: true, timeout: time.Second,
			directoryProviderSourceAdoption: &directoryProviderSourceAdoptionState{
				schema: DirectoryRoleInventoryValidate,
				scope:  DirectoryProviderSourceAdoptionConfiguration{TenantID: "configured", OrganizationID: "bound-organization"},
			}},
	}
	service, err := (FeatureSet{state: state}).DirectoryProviderSourceAdoption()
	if err != nil {
		t.Fatal(err)
	}
	got, err := service.Adopt(t.Context(), organization.Authentication{TenantID: "other-configured"}, "127.0.0.1", ssopg.ProviderRoleSourceAdoptionRequest{})
	if !errors.Is(err, sso.ErrForbidden) || got.Adopted || got.Completion.Binding.CommandID != "" {
		t.Fatal("another known graph tenant reached the configured adoption owner", err)
	}
	got, err = service.Adopt(t.Context(), organization.Authentication{TenantID: "unknown"}, "127.0.0.1", ssopg.ProviderRoleSourceAdoptionRequest{})
	if !errors.As(err, new(identity.UnavailableError)) || got.Adopted || got.Completion.Binding.CommandID != "" {
		t.Fatal("an unconfigured tenant reached adoption", err)
	}
	if state.active != 0 {
		t.Fatal("denied adoption leaked a graph operation")
	}
}

func TestDirectoryProviderSourceAdoptionCompositionKeepsDefaultUnselected(t *testing.T) {
	t.Parallel()
	if owner, err := composeDirectoryProviderSourceAdoption(StoreConfiguration{}, ReferenceDependencies{}, nil, nil, nil); err != nil || owner != nil {
		t.Fatal("ordinary composition selected an adoption owner", err)
	}
	selected := StoreConfiguration{DirectoryProviderSourceAdoption: &DirectoryProviderSourceAdoptionConfiguration{
		TenantID: "tenant", OrganizationID: "organization", PolicyID: "policy", KeyReference: "key",
	}}
	if owner, err := composeDirectoryProviderSourceAdoption(selected, ReferenceDependencies{}, nil, nil, nil); !errors.As(err, new(identity.InvalidInputError)) || owner != nil {
		t.Fatal("an adoption selection without its native owners was accepted", err)
	}
	if stores, err := ComposeStores(selected, ReferenceDependencies{}); !errors.As(err, new(identity.InvalidInputError)) || stores.state != nil {
		t.Fatal("ordinary composition accepted adoption without an explicit schema profile", err)
	}
}

func TestDirectoryProviderSourceAdoptionRejectsInvalidSchemaWithoutDependencies(t *testing.T) {
	t.Parallel()
	for _, phase := range []DirectoryRoleInventorySchema{0, 3} {
		stores, err := ComposeStoresWithDirectoryProviderSourceAdoption(StoreConfiguration{}, ReferenceDependencies{}, phase)
		if stores.state != nil || !errors.As(err, new(identity.InvalidInputError)) {
			t.Fatal("invalid adoption schema was composed", err)
		}
	}
}

func TestDirectoryProviderSourceAdoptionRedactsBorrowedConfiguration(t *testing.T) {
	t.Parallel()
	for _, value := range []any{
		DirectoryProviderSourceAdoptionConfiguration{TenantID: "private-tenant", OrganizationID: "private-org", PolicyID: "private-policy", KeyReference: "private-key"},
		DirectoryProviderSourceAdoptionService{},
	} {
		if _, err := json.Marshal(value); !errors.Is(err, sso.ErrSensitiveSerialization) {
			t.Fatal("adoption type permitted implicit serialization", err)
		}
		if encoder, ok := value.(interface{ MarshalText() ([]byte, error) }); !ok {
			t.Fatal("adoption type does not block text serialization")
		} else if _, err := encoder.MarshalText(); !errors.Is(err, sso.ErrSensitiveSerialization) {
			t.Fatal("adoption type permitted text serialization", err)
		}
		if got := fmt.Sprintf("%+v", value); !strings.HasSuffix(got, "(redacted)") || strings.Contains(got, "private-") {
			t.Fatal("adoption type disclosed borrowed configuration")
		}
	}
}
