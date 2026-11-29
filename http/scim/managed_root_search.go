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

const managedRootSearchOperation = "identity.scim.search"

// ManagedRootSearchExecutor owns managed bearer authentication, both resource
// policies, mixed SearchRequest planning and a single bounded mixed snapshot.
// It calls admission synchronously after authorization and planning and before
// reading resources. Implementations must honor ctx, support concurrent calls
// and neither retain borrowed inputs or admission nor start detached work.
type ManagedRootSearchExecutor interface {
	ExecuteManagedAdmittedRootSearch(context.Context, identity.TenantID, scim.Request, int, scim.ProtocolAdmission) (scim.Response, error)
}

// ManagedRootSearchConfig selects one mixed User and Group Search. Network and
// Limits match the outer router and native profile; Rate uses the shared atomic
// SCIM protocol budget. MaximumMembers is 0..scim.DefaultGroupMembers; zero
// permits only empty Groups. MaximumDuration is 1ms..30s and earlier deadlines
// win. Borrowed dependencies must outlive the feature.
type ManagedRootSearchConfig struct {
	Network         identityhttp.NetworkConfig
	Executor        ManagedRootSearchExecutor
	Rate            ProtocolRateConfig
	Limits          scim.Limits
	MaximumDuration time.Duration
	MaximumMembers  int
}

// Format redacts native dependencies and protocol rate-key custody.
func (ManagedRootSearchConfig) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "scimhttp.ManagedRootSearchConfig(redacted)")
}

// MarshalJSON rejects implicit runtime configuration export.
func (ManagedRootSearchConfig) MarshalJSON() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}

// MarshalText rejects implicit runtime configuration export.
func (ManagedRootSearchConfig) MarshalText() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}

// NewManagedRootSearchFeature selects only POST /scim/v2/.search. It forwards
// bounded SearchRequest bytes to the native mixed owner and preserves its
// complete ListResponse. No other route or authority is selected; compose
// disjoint operations under the canonical "scim" feature ID.
func NewManagedRootSearchFeature(c ManagedRootSearchConfig) (identityhttp.Feature, error) {
	if missingManagedOwner(c.Executor) || c.MaximumMembers < 0 || c.MaximumMembers > scim.DefaultGroupMembers {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	executor, maximumMembers := c.Executor, c.MaximumMembers
	return newManagedSearchFeature(managedSearchTransportConfig{
		network: c.Network, rate: c.Rate, limits: c.Limits, duration: c.MaximumDuration,
	}, managedSearchTarget{
		path: "/scim/v2/.search", operationID: managedRootSearchOperation, operation: scim.Search,
		mappingAttribute: "id", wire: func(limits scim.Limits, bodyMaximum int) *identityhttp.WireOperation {
			return managedRootSearchWire(limits, bodyMaximum, maximumMembers)
		},
	}, func(ctx context.Context, tenant identity.TenantID, request scim.Request, admit scim.ProtocolAdmission) (scim.Response, error) {
		return executor.ExecuteManagedAdmittedRootSearch(ctx, tenant, request, maximumMembers, admit)
	})
}
