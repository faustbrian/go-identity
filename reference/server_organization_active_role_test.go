package reference

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	ratepg "github.com/faustbrian/go-rate-limit/v2/postgres"
)

var _ organizationhttp.ActiveRoleReader = (*OrganizationActiveRoleDisplayReader)(nil)

func activeRoleHTTPSelection() StoreConfiguration {
	return StoreConfiguration{
		Organization: &OrganizationConfiguration{ActiveSelection: true},
		Session:      &SessionConfiguration{},
		HTTPRate:     &HTTPRateConfiguration{MaximumDuration: time.Second},
		HTTPOrganization: &HTTPOrganizationConfiguration{
			MemberActiveRoleGet: true,
			SafeNamespace:       "active-role-safe", EmergencyMaximumKeys: 16,
			Degraded: func(context.Context, identityhttp.SafeRateEvent) error { return nil },
		},
	}
}

func TestOrganizationActiveRoleHTTPRequiresExistingActiveSelection(t *testing.T) {
	c := activeRoleHTTPSelection()
	for _, owner := range []*organizationState{nil, {}} {
		if out, err := composeOrganizationHTTP(c, owner, &httpRateState{backend: &ratepg.Store{}}); err == nil || out != nil {
			t.Fatal("active-role transport invented native selection authority")
		}
	}
	owner := &organizationState{activeSelection: true}
	out, err := composeOrganizationHTTP(c, owner, &httpRateState{backend: &ratepg.Store{}})
	if err != nil || out == nil {
		t.Fatal("selected native display must compose without manager ports or administrative configuration", err)
	}
	t.Cleanup(out.close)
	if !out.safe.Configured() || out.admin != nil || out.secret != nil {
		t.Fatal("active-role display must select only the shared safe-rate budget")
	}
}

func TestOrganizationActiveRoleHTTPBorrowsExistingGuardedReader(t *testing.T) {
	for _, selected := range []bool{false, true} {
		server, network, primary := recipientInvitationHTTPServer(t, false)
		state := server.state
		state.features.organization.activeSelection = true
		state.features.organization.operations = &organizationpg.OperationService{}
		state.features.httpOrganization.config = HTTPOrganizationConfiguration{MemberActiveGet: !selected, MemberActiveRoleGet: selected}
		reader, err := server.organizationActiveRoleHTTPReader(state.features.httpOrganization.config)
		if err != nil {
			t.Fatal("role display selection failed before startup", err)
		}
		if selected {
			guarded, ok := reader.(*OrganizationActiveRoleDisplayReader)
			if !ok || guarded.state != state {
				t.Fatal("HTTP composition bypassed the existing graph-bound display handle")
			}
		} else if reader != nil {
			t.Fatal("ordinary member read implicitly selected role display")
		}
		feature, err := server.organizationFeature(network)
		if err != nil || feature == nil {
			t.Fatal("selected HTTP contribution unavailable", err)
		}
		ops := feature.Operations()
		want, path := "identity.organization.member.active-get", "/v1/organization/member/active-get"
		if selected {
			want, path = "identity.organization.member.active-role-get", "/v1/organization/member/active-role-get"
		}
		if len(ops) != 1 || ops[0].Record.OperationID != want || ops[0].Route.Path != path || ops[0].Route.Method != http.MethodGet || ops[0].Route.RatePolicy != "rate.safe" || ops[0].Route.CSRF.Mode != identityhttp.CSRFNone {
			t.Fatal("independent selection changed the canonical safe bearer read")
		}
		if ops[0].Wire == nil || !json.Valid(ops[0].Wire.Definition) {
			t.Fatal("selected read lost its concrete wire definition")
		}
		if selected && !strings.Contains(string(ops[0].Wire.Definition), "CheckPermission remains authoritative") {
			t.Fatal("transport advertised role display as permission authority")
		}
		if primary.calls != 0 {
			t.Fatal("selection or descriptor construction authenticated a session")
		}
	}
}

func TestOrganizationActiveRoleHTTPRefusesUnselectedGraph(t *testing.T) {
	server := &Server{}
	if reader, err := server.organizationActiveRoleHTTPReader(HTTPOrganizationConfiguration{}); err != nil || reader != nil {
		t.Fatal("disabled role display acquired a graph dependency", err)
	}
	if reader, err := server.organizationActiveRoleHTTPReader(HTTPOrganizationConfiguration{MemberActiveRoleGet: true}); err == nil || reader != nil {
		t.Fatal("selected role display invented a missing graph")
	}
}
