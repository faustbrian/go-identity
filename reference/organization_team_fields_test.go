package reference

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
)

var _ organizationhttp.TeamFieldsService = (*OrganizationTeamFieldsService)(nil)

func TestOrganizationTeamFieldsRetainsSelectionLifetimeAndTenant(t *testing.T) {
	if handle, err := (FeatureSet{}).OrganizationTeamFields(); err == nil || handle != nil {
		t.Fatal("absent graph selected fields")
	}
	lifetime, cancel := context.WithCancel(context.Background())
	defer cancel()
	drained := make(chan struct{})
	close(drained)
	state := &storeState{durable: true, lifetime: lifetime, cancel: cancel, drained: drained, tenants: map[string]*tenantRecovery{"tenant": {}}, features: &featureState{composed: true, ready: true, timeout: time.Second, organization: &organizationState{operations: &organizationpg.OperationService{}}}}
	if handle, err := (FeatureSet{state: state}).OrganizationTeamFields(); err == nil || handle != nil {
		t.Fatal("ordinary organization implicitly selected fields")
	}
	state.features.organization.teamFieldsProfile = organization.TeamFieldsProfile{SchemaID: "extra", SchemaVersion: 1, Fingerprint: [32]byte{1}}
	handle, err := (FeatureSet{state: state}).OrganizationTeamFields()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := handle.GetTeamFields(t.Context(), organization.TeamReadRequest{Authentication: organization.Authentication{TenantID: "other"}}); err == nil {
		t.Fatal("foreign tenant reached native owner")
	}
	if err := (StoreSet{state: state}).Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	var unavailable identity.UnavailableError
	if _, err := handle.GetTeamFields(t.Context(), organization.TeamReadRequest{Authentication: organization.Authentication{TenantID: "tenant"}}); !errors.As(err, &unavailable) {
		t.Fatal("closed graph reached native fields", err)
	}
	if _, err := handle.CreateTeamFields(t.Context(), organization.TeamFieldsCreateOperationRequest{}, "127.0.0.1"); !errors.As(err, &unavailable) {
		t.Fatal("closed graph reached create", err)
	}
	if _, err := handle.UpdateTeamFields(t.Context(), organization.TeamFieldsUpdateOperationRequest{}, "127.0.0.1"); !errors.As(err, &unavailable) {
		t.Fatal("closed graph reached update", err)
	}
}

func TestOrganizationTeamFieldsHTTPBorrowsOnlySelectedNativeOwner(t *testing.T) {
	server, _, primary := recipientInvitationHTTPServer(t, false)
	server.state.features.organization.operations = &organizationpg.OperationService{}
	server.state.features.httpOrganization.config = HTTPOrganizationConfiguration{TeamCreate: true, TeamFields: true}
	if selected, err := server.organizationTeamFieldsHTTPConfig(server.state.features.httpOrganization.config); err == nil || selected != nil {
		t.Fatal("HTTP invented native selected fields")
	}
	profile := organization.TeamFieldsProfile{SchemaID: "extra", SchemaVersion: 1, Fingerprint: [32]byte{1}}
	server.state.features.organization.teamFieldsProfile = profile
	selected, err := server.organizationTeamFieldsHTTPConfig(server.state.features.httpOrganization.config)
	if err != nil || selected == nil || selected.Profile != profile {
		t.Fatal("selected structural profile changed", err)
	}
	borrowed, ok := selected.Service.(*OrganizationTeamFieldsService)
	if !ok || borrowed.state != server.state {
		t.Fatal("HTTP selected alternate owner")
	}
	if primary.calls != 0 {
		t.Fatal("typed TEAM selection performed IO")
	}
}

func TestOrganizationTeamFieldsOptionalHistoryPreservesExistingPrefix(t *testing.T) {
	s := StoreSet{state: &storeState{features: &featureState{organization: &organizationState{}}}}
	base := []migrationHistory{{namespace: "installed"}}
	before, err := s.organizationTeamFieldsMigrationCatalog(t.Context(), base)
	if err != nil || len(before) != 1 {
		t.Fatal("unselected fields installed optional history", err)
	}
	s.state.features.organization.teamFieldsProfile = organization.TeamFieldsProfile{SchemaID: "extra", SchemaVersion: 1, Fingerprint: [32]byte{1}}
	after, err := s.organizationTeamFieldsMigrationCatalog(t.Context(), base)
	if err != nil || len(after) != 2 || after[0].namespace != "installed" {
		t.Fatal("selected history changed baseline", err)
	}
	want, err := (organizationpg.TeamFieldsMigrationSource{Version: 1}).Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if after[1].namespace != "identity_organization_team_fields" || len(after[1].history) != 1 || after[1].history[0] != want[0] || after[1].owners[1] != "organization/postgres" {
		t.Fatal("selected history lost native bytes/owner")
	}
}
