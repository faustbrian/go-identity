package scimhttp

import (
	"context"
	"fmt"
	"io"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	scim "github.com/faustbrian/go-scim"
)

const managedGroupsSearchOperation = "identity.scim.group-search"

// ManagedGroupsSearchExecutor owns current managed bearer and operation
// authority, Group SearchRequest planning and the native Group snapshot, with
// the given member ceiling. It invokes admission synchronously once, after
// authority and planning but before a resource read, with its private client.
// Implementations must honor ctx, support concurrent calls and neither retain
// borrowed inputs or admission nor start detached work.
type ManagedGroupsSearchExecutor interface {
	ExecuteManagedAdmittedGroupSearch(context.Context, identity.TenantID, scim.Request, int, scim.ProtocolAdmission) (scim.Response, error)
}

// ManagedGroupsSearchConfig selects one managed Group Search. Network and
// Limits match the outer router and native profile; Rate shares the existing
// atomic SCIM protocol budget. MaximumMembers is 0..scim.DefaultGroupMembers,
// where zero permits empty Groups only. MaximumDuration is 1ms..30s; earlier
// deadlines win. Borrowed dependencies must outlive requests.
type ManagedGroupsSearchConfig struct {
	Network         identityhttp.NetworkConfig
	Executor        ManagedGroupsSearchExecutor
	Rate            ProtocolRateConfig
	Limits          scim.Limits
	MaximumDuration time.Duration
	MaximumMembers  int
}

// Format redacts borrowed dependencies and protocol rate-key custody.
func (ManagedGroupsSearchConfig) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "scimhttp.ManagedGroupsSearchConfig(redacted)")
}

// MarshalJSON prevents implicit runtime configuration export.
func (ManagedGroupsSearchConfig) MarshalJSON() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}

// MarshalText prevents implicit runtime configuration export.
func (ManagedGroupsSearchConfig) MarshalText() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}

// NewManagedGroupsSearchFeature selects only POST /scim/v2/Groups/.search.
// It forwards bounded SearchRequest bytes to the managed native owner and
// does not select GET, User Search or mixed root Search. Compose disjoint
// operations under the canonical "scim" feature ID; the server retains raw
// read/write limits. Construction performs no request or native work.
func NewManagedGroupsSearchFeature(c ManagedGroupsSearchConfig) (identityhttp.Feature, error) {
	if missingManagedOwner(c.Executor) || c.MaximumMembers < 0 || c.MaximumMembers > scim.DefaultGroupMembers {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	executor, maximumMembers := c.Executor, c.MaximumMembers
	return newManagedSearchFeature(managedSearchTransportConfig{
		network: c.Network, rate: c.Rate, limits: c.Limits, duration: c.MaximumDuration,
	}, managedSearchTarget{
		path: "/scim/v2/Groups/.search", operationID: managedGroupsSearchOperation, operation: scim.GroupSearch,
		mappingAttribute: "displayName", wire: func(limits scim.Limits, bodyMaximum int) *identityhttp.WireOperation {
			return managedGroupsSearchWire(limits, bodyMaximum, maximumMembers)
		},
	}, func(ctx context.Context, tenant identity.TenantID, request scim.Request, admit scim.ProtocolAdmission) (scim.Response, error) {
		return executor.ExecuteManagedAdmittedGroupSearch(ctx, tenant, request, maximumMembers, admit)
	})
}
