package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
	scimpg "github.com/faustbrian/go-scim/postgres"
)

const managedSCIMGroupBulkField = "reference_http_managed_scim_group_bulk"

// HTTPManagedSCIMGroupBulkConfiguration opts into Group-only SCIM Bulk. It
// borrows the configured managed provisioning owner and protocol rate budget,
// and its member ceiling must match any selected individual Group routes.
// Request and response limits are part of the durable native retry profile;
// keep them unchanged for pending operations. This never selects User Bulk.
type HTTPManagedSCIMGroupBulkConfiguration struct {
	Policy scimpg.ManagedGroupBulkPolicy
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
