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
const managedSCIMBulkField = "reference_http_managed_scim_bulk"
const managedSCIMBulkWithUserReplaceField = "reference_http_managed_scim_bulk_with_user_replace"
const managedSCIMBulkWithUserMutationsField = "reference_http_managed_scim_bulk_with_user_mutations"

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

// HTTPManagedSCIMBulkConfiguration selects the managed Bulk route with the
// same policy for native execution and its published wire contract. User POST
// creates no membership. The selected route determines availability of PUT.
type HTTPManagedSCIMBulkConfiguration struct {
	Policy scimpg.ManagedBulkPolicy
}

// HTTPManagedSCIMBulkUserMutationsConfiguration applies one selection to the
// native executor and the documented Bulk operation. Users selects PUT and
// PATCH; Policy still controls POST and DELETE separately.
type HTTPManagedSCIMBulkUserMutationsConfiguration struct {
	Policy scimpg.ManagedBulkPolicy
	Users  scimpg.ManagedBulkUserMutations
}

type managedSCIMBulkSelection struct {
	policy scimpg.ManagedBulkPolicy
	users  scimpg.ManagedBulkUserMutations
	field  string
}

func selectedManagedSCIMBulk(c StoreConfiguration) (*managedSCIMBulkSelection, error) {
	var option *managedSCIMBulkSelection
	var routes int
	if c.SCIMBulk != nil {
		routes++
	}
	if selected := c.HTTPManagedSCIMGroupBulk; selected != nil {
		option = &managedSCIMBulkSelection{policy: scimpg.ManagedBulkPolicy{Group: selected.Policy}, field: managedSCIMGroupBulkField}
		routes++
	}
	if selected := c.HTTPManagedSCIMGroupAndUserDeleteBulk; selected != nil {
		option = &managedSCIMBulkSelection{policy: scimpg.ManagedBulkPolicy{Group: selected.Policy, UserDelete: true}, field: managedSCIMGroupAndUserDeleteBulkField}
		routes++
	}
	if selected := c.HTTPManagedSCIMBulk; selected != nil {
		option = &managedSCIMBulkSelection{policy: selected.Policy, field: managedSCIMBulkField}
		routes++
	}
	if selected := c.HTTPManagedSCIMBulkWithUserReplace; selected != nil {
		option = &managedSCIMBulkSelection{policy: selected.Policy, users: scimpg.ManagedBulkUserMutations{Replace: true}, field: managedSCIMBulkWithUserReplaceField}
		routes++
	}
	if selected := c.HTTPManagedSCIMBulkWithUserMutations; selected != nil {
		option = &managedSCIMBulkSelection{policy: selected.Policy, users: selected.Users, field: managedSCIMBulkWithUserMutationsField}
		routes++
	}
	if routes > 1 {
		return option, identity.InvalidInputError{Field: option.field}
	}
	return option, nil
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

type referenceManagedBulkExecutor struct {
	state  *storeState
	native *scimpg.ManagedConnectionService
	policy scimpg.ManagedBulkPolicy
	users  scimpg.ManagedBulkUserMutations
}

func (s referenceManagedBulkExecutor) ExecuteManagedBulkProtocol(ctx context.Context, tenant identity.TenantID, request scim.BulkRequest, admit scim.ProtocolAdmission) ([]byte, error) {
	bounded, done, err := s.state.enterFeature(ctx, true)
	if err != nil {
		return nil, scim.NewError(503, "")
	}
	defer done()
	return s.native.ExecuteManagedBulkWithUserMutationsProtocol(bounded, tenant, request, s.policy, s.users, admit)
}

func (s *Server) managedSCIMBulkFeature(selected *managedSCIMUsersState, network identityhttp.NetworkConfig) (identityhttp.Feature, error) {
	mode := selected.bulk
	policy := mode.policy.Group
	field := mode.field
	if policy.Request.MaxPayloadBytes > selected.limits.BodyBytes || policy.Response.ErrorDetailBytes > selected.limits.ErrorDetailBytes {
		return identityhttp.Feature{}, identity.InvalidInputError{Field: field}
	}
	owner := referenceManagedGroupBulkExecutor{state: s.state, native: selected.native, policy: policy}
	var feature identityhttp.Feature
	var err error
	switch field {
	case managedSCIMBulkField, managedSCIMBulkWithUserReplaceField, managedSCIMBulkWithUserMutationsField:
		config := scimhttp.ManagedBulkConfig{
			Network: network, Executor: referenceManagedBulkExecutor{state: s.state, native: selected.native, policy: mode.policy, users: mode.users},
			Rate: selected.rate, Request: policy.Request, Response: policy.Response, MaximumDuration: selected.maximum,
			UserCreate: mode.policy.UserCreate, UserDelete: mode.policy.UserDelete,
		}
		switch field {
		case managedSCIMBulkWithUserMutationsField:
			feature, err = scimhttp.NewManagedBulkWithUserMutationsFeature(config, scimhttp.ManagedBulkUserMutations{Replace: mode.users.Replace, Patch: mode.users.Patch})
		case managedSCIMBulkWithUserReplaceField:
			feature, err = scimhttp.NewManagedBulkWithUserReplaceFeature(config)
		default:
			feature, err = scimhttp.NewManagedBulkFeature(config)
		}
	case managedSCIMGroupAndUserDeleteBulkField:
		feature, err = scimhttp.NewManagedGroupAndUserDeleteBulkFeature(scimhttp.ManagedGroupAndUserDeleteBulkConfig{
			Network: network, Executor: referenceManagedGroupAndUserDeleteBulkExecutor(owner),
			Rate: selected.rate, Request: policy.Request, Response: policy.Response, MaximumDuration: selected.maximum,
		})
	case managedSCIMGroupBulkField:
		feature, err = scimhttp.NewManagedGroupBulkFeature(scimhttp.ManagedGroupBulkConfig{
			Network: network, Executor: owner,
			Rate: selected.rate, Request: policy.Request, Response: policy.Response, MaximumDuration: selected.maximum,
		})
	default:
		return identityhttp.Feature{}, identity.InvalidInputError{Field: field}
	}
	if err != nil {
		return identityhttp.Feature{}, identity.InvalidInputError{Field: field}
	}
	return feature, nil
}
