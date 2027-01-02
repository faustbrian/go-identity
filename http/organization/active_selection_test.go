package organizationhttp_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	organization "github.com/faustbrian/go-organization"
)

type activeOrganizationPort struct {
	set organization.ActiveOrganizationOperationRequest
	get organization.ActiveOrganizationReadRequest
	// zeroBefore commits a transition from version 0, which no live session
	// has, so the receipt cannot be this request's.
	zeroBefore bool
}

func (p *activeOrganizationPort) SetActiveOrganization(_ context.Context, r organization.ActiveOrganizationOperationRequest, _ string) (organization.StoreResult, error) {
	p.set = r
	command, err := identity.NewCommandID()
	if err != nil {
		return organization.StoreResult{}, err
	}
	op := organization.ActiveSet.Descriptor()
	before := uint64(1)
	if p.zeroBefore {
		before = 0
	}
	return organization.StoreResult{
		Receipt: identity.CommandResult{
			Binding: identity.CommandBinding{CommandID: command, TenantID: r.Authentication.TenantID, UserID: "user-a", ActorID: "user-a", ActorKind: authorization.SubjectUser, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: "organization-policy", PolicyVersion: 1, RecordID: r.SessionID, CorrelationID: r.CorrelationID},
			Outcome: identity.CommitOutcomeCommitted, AuditEventID: "selection-event",
			Feature: &identity.FeatureReceipt{Operation: op, BeforeVersion: before, AfterVersion: before + 1},
		},
		MemberID: "user-a",
	}, nil
}

func (p *activeOrganizationPort) GetActiveOrganization(_ context.Context, r organization.ActiveOrganizationReadRequest) (organization.ActiveOrganizationView, error) {
	p.get = r
	return organization.ActiveOrganizationView{SessionID: "session-a", SessionVersion: 1}, nil
}

func TestActiveOrganizationUsesExactAuthenticatedSession(t *testing.T) {
	f := newFixture(t)
	p := &activeOrganizationPort{}
	f.c.Service, f.c.AdminRate, f.c.ActiveOrganization = nil, nil, p
	feature, err := organizationhttp.NewFeature(organizationhttp.FeatureConfig{Config: f.c, ActiveSet: true, ActiveGet: true})
	if err != nil {
		t.Fatal(err)
	}
	h, err := identityhttp.NewSelectedHandler(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	get := request(f, "/v1/organization/active-get", "", false)
	get.Method = http.MethodGet
	w := serve(t, h, get)
	var current struct {
		Selected     bool
		Organization *organizationhttp.OrganizationView
	}
	if err := json.Unmarshal(w.Body.Bytes(), &current); err != nil || w.Code != http.StatusOK || current.Selected || current.Organization != nil || p.get.Authentication.TenantID != "tenant-a" {
		t.Fatalf("unselected read did not return explicit none: HTTP %d", w.Code)
	}
	set := request(f, "/v1/organization/active-set", `{"organizationID":"organization-a"}`, true)
	w = serve(t, h, set)
	var receipt organizationhttp.MutationResponse
	if err := json.Unmarshal(w.Body.Bytes(), &receipt); err != nil || w.Code != http.StatusOK || !receipt.Committed || receipt.AfterVersion != 2 || receipt.OrganizationID != "" || receipt.Recovery == nil || receipt.Recovery.RecordID != "session-a" {
		t.Fatalf("active organization did not return the native receipt: HTTP %d", w.Code)
	}
	if p.set.SessionID != "session-a" || p.set.OrganizationID != "organization-a" || p.set.Authentication.TenantID != "tenant-a" || p.set.IdempotencyKey == (identity.IdempotencyKey{}) || f.rate.calls != 0 {
		t.Fatal("selection replaced current authenticated session or safe admission")
	}
	clearSelection := request(f, "/v1/organization/active-set", `{"organizationID":null}`, true)
	clearSelection.Header.Set("Idempotency-Key", "clear-key")
	w = serve(t, h, clearSelection)
	if w.Code != http.StatusOK || p.set.SessionID != "session-a" || p.set.OrganizationID != "" {
		t.Fatalf("explicit clear did not reach the exact session owner: HTTP %d", w.Code)
	}
}

func TestActiveOrganizationOperationsAreIndependentlySelected(t *testing.T) {
	for _, tt := range []struct {
		op     organization.Operation
		method string
		path   string
	}{
		{organization.ActiveSet, http.MethodPost, "/v1/organization/active-set"},
		{organization.ActiveGet, http.MethodGet, "/v1/organization/active-get"},
	} {
		t.Run(string(tt.op), func(t *testing.T) {
			f := newFixture(t)
			f.c.Service, f.c.AdminRate, f.c.ActiveOrganization = nil, nil, &activeOrganizationPort{}
			feature, err := organizationhttp.NewFeature(organizationhttp.FeatureConfig{Config: f.c, ActiveSet: tt.op == organization.ActiveSet, ActiveGet: tt.op == organization.ActiveGet})
			if err != nil {
				t.Fatal(err)
			}
			ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
			if err != nil || len(ops) != 1 {
				t.Fatal("only the chosen operation should be exposed", err)
			}
			op := ops[0]
			if op.Record.OperationID != string(tt.op) || op.Route.Path != tt.path || op.Route.Method != tt.method || op.Route.CSRF != (identityhttp.CSRFPolicy{Mode: identityhttp.CSRFNone}) || op.Route.RatePolicy != "rate.safe" || op.Wire == nil {
				t.Fatal("selected operation metadata does not match the bearer route")
			}
		})
	}
}
