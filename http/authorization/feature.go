// Package authorizationhttp serves the administrative authorization routes:
// identity.admin.permission-check and identity.admin.user-role-set. The actor
// is always the current session's verified user, never a request field; the
// tenant is the HTTPS host-mapped tenant. Native owners authorize the actor,
// enforce no-escalation and fence revisions; this package only authenticates,
// charges the shared administrative quota and maps the closed wire.
package authorizationhttp

import (
	"context"
	"reflect"
	"time"

	authorization "github.com/faustbrian/go-authorization/v5"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
)

const (
	permissionCheckOperation = "identity.admin.permission-check"
	permissionCheckPath      = "/v1/admin/permission-check"
	maximumResponseBytes     = 16384
)

// Owners resolves the tenant-bound native administrative authorization owner.
// It must return an error, never a nil owner, for an unknown tenant.
type Owners interface {
	AuthorizationService(identity.TenantID) (authorization.AuthorizationService, error)
}

// Revisions reads the deployment catalog's current positive revision.
type Revisions interface {
	CurrentRevision(context.Context) (authorization.Revision, error)
}

// SafeRate is the shared rate.safe quota, which http/catalog.json selects for
// identity.admin.permission-check; *identityhttp.SafeRateLimiter implements
// it. Only an admitted result passes; a known limit carries 1..60 seconds.
type SafeRate interface {
	Configured() bool
	Admit(context.Context, identityhttp.NetworkFacts, string, identity.UserID) (identityhttp.SafeRateResult, error)
}

// Config selects the routes. Network is copied; Sessions, Owners, Revisions
// and SafeRate are borrowed and must outlive concurrent requests. Cookie is the
// original session cookie policy; MaximumDuration is 1ms..30s.
type Config struct {
	Network         identityhttp.NetworkConfig
	Sessions        *session.SessionService
	Cookie          session.CookiePolicy
	Owners          Owners
	Revisions       Revisions
	SafeRate        SafeRate
	Now             func() time.Time
	MaximumDuration time.Duration
	PermissionCheck bool
}

// NewFeature builds the selected routes. At least one route must be selected.
func NewFeature(c Config) (identityhttp.Feature, error) {
	if !c.PermissionCheck || c.Sessions == nil || !c.Sessions.Configured() || missing(c.Owners) || missing(c.Revisions) || missing(c.SafeRate) || !c.SafeRate.Configured() || c.Now == nil || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	var operations []identityhttp.OperationDescriptor
	h, err := newPermissionCheckHandler(c)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "authorization", OperationID: permissionCheckOperation, Handler: h, CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFNone}, MaximumSerializedBytes: maximumResponseBytes})
	if err != nil {
		return identityhttp.Feature{}, err
	}
	if op.Wire, err = permissionCheckWire(c.Cookie); err != nil {
		return identityhttp.Feature{}, err
	}
	operations = append(operations, op)
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "authorization", Operations: operations})
}

func missing(owner any) bool {
	if owner == nil {
		return true
	}
	v := reflect.ValueOf(owner)
	nillable := v.Kind() == reflect.Pointer || v.Kind() == reflect.Chan || v.Kind() == reflect.Func || v.Kind() == reflect.Map || v.Kind() == reflect.Slice || v.Kind() == reflect.Interface
	return nillable && v.IsNil()
}
