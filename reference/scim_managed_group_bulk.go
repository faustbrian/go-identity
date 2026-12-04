package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	scimhttp "github.com/faustbrian/go-identity/http/scim"
	scim "github.com/faustbrian/go-scim"
	scimpg "github.com/faustbrian/go-scim/postgres"
)

const managedSCIMGroupBulkField = "reference_http_managed_scim_group_bulk"
const managedSCIMGroupAndUserDeleteBulkField = "reference_http_managed_scim_group_and_user_delete_bulk"

// HTTPManagedSCIMGroupBulkConfiguration opts into Group-only SCIM Bulk. It
// borrows the configured managed provisioning owner and protocol rate budget,
// and its member ceiling must match any selected individual Group routes.
// Request and response limits are part of the durable native retry profile;
// keep them unchanged for pending operations. This never selects User Bulk.
type HTTPManagedSCIMGroupBulkConfiguration struct {
	Policy scimpg.ManagedGroupBulkPolicy
}

// HTTPManagedSCIMGroupAndUserDeleteBulkConfiguration opts into Groups and
// acyclic User DELETE for the existing managed provisioning owner. Other User
// writes remain unselected. Retain the same policy for original-request retry.
type HTTPManagedSCIMGroupAndUserDeleteBulkConfiguration struct {
	Policy scimpg.ManagedGroupBulkPolicy
}

func selectedManagedSCIMBulk(c StoreConfiguration) (*scimpg.ManagedGroupBulkPolicy, string) {
	if selected := c.HTTPManagedSCIMGroupAndUserDeleteBulk; selected != nil {
		return &selected.Policy, managedSCIMGroupAndUserDeleteBulkField
	}
	if selected := c.HTTPManagedSCIMGroupBulk; selected != nil {
		return &selected.Policy, managedSCIMGroupBulkField
	}
	return nil, ""
}

type referenceManagedGroupBulkExecutor struct {
	state  *storeState
	native *scimpg.ManagedConnectionService
	policy scimpg.ManagedGroupBulkPolicy
}

func (s referenceManagedGroupBulkExecutor) ExecuteManagedGroupBulkProtocol(ctx context.Context, tenant identity.TenantID, request scim.BulkRequest, admit scim.ProtocolAdmission) ([]byte, error) {
	bounded, done, err := s.state.enterFeature(ctx, true)
	if err != nil {
		return nil, scim.NewError(503, "")
	}
	defer done()
	return s.native.ExecuteManagedGroupBulkProtocol(bounded, tenant, request, s.policy, admit)
}

type referenceManagedGroupAndUserDeleteBulkExecutor referenceManagedGroupBulkExecutor

func (s referenceManagedGroupAndUserDeleteBulkExecutor) ExecuteManagedGroupAndUserDeleteBulkProtocol(ctx context.Context, tenant identity.TenantID, request scim.BulkRequest, admit scim.ProtocolAdmission) ([]byte, error) {
	bounded, done, err := s.state.enterFeature(ctx, true)
	if err != nil {
		return nil, scim.NewError(503, "")
	}
	defer done()
	return s.native.ExecuteManagedGroupAndUserDeleteBulkProtocol(bounded, tenant, request, s.policy, admit)
}

func (s *Server) managedSCIMBulkFeature(selected *managedSCIMUsersState, policy scimpg.ManagedGroupBulkPolicy, network identityhttp.NetworkConfig) (identityhttp.Feature, error) {
	field := managedSCIMGroupBulkField
	if selected.bulkUserDelete {
		field = managedSCIMGroupAndUserDeleteBulkField
	}
	if policy.Request.MaxPayloadBytes > selected.limits.BodyBytes || policy.Response.ErrorDetailBytes > selected.limits.ErrorDetailBytes {
		return identityhttp.Feature{}, identity.InvalidInputError{Field: field}
	}
	owner := referenceManagedGroupBulkExecutor{state: s.state, native: selected.native, policy: policy}
	var feature identityhttp.Feature
	var err error
	if selected.bulkUserDelete {
		feature, err = scimhttp.NewManagedGroupAndUserDeleteBulkFeature(scimhttp.ManagedGroupAndUserDeleteBulkConfig{
			Network: network, Executor: referenceManagedGroupAndUserDeleteBulkExecutor(owner),
			Rate: selected.rate, Request: policy.Request, Response: policy.Response, MaximumDuration: selected.maximum,
		})
	} else {
		feature, err = scimhttp.NewManagedGroupBulkFeature(scimhttp.ManagedGroupBulkConfig{
			Network: network, Executor: owner,
			Rate: selected.rate, Request: policy.Request, Response: policy.Response, MaximumDuration: selected.maximum,
		})
	}
	if err != nil {
		return identityhttp.Feature{}, identity.InvalidInputError{Field: field}
	}
	return feature, nil
}
