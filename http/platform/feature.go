// Package platformhttp serves the platform authority catalog routes: create,
// update and delete of platform permission statements and roles. The actor is
// always the current control-plane session's fresh administrator, never a
// request field, and the routes answer only on the control-plane tenant's
// host. The native owner decides the action, rechecks the session inside its
// Work and fences catalog and item versions; this package only authenticates,
// charges the shared administrative quota and maps the closed wire.
package platformhttp

import (
	"bytes"
	"context"
	"errors"
	"io"
	"reflect"
	"time"

	authorization "github.com/faustbrian/go-authorization/v5"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
)

const (
	statementCreateOperation = "identity.platform.permission-statement.create"
	statementUpdateOperation = "identity.platform.permission-statement.update"
	statementDeleteOperation = "identity.platform.permission-statement.delete"
	roleCreateOperation      = "identity.platform.role.create"
	roleUpdateOperation      = "identity.platform.role.update"
	roleDeleteOperation      = "identity.platform.role.delete"
	maximumResponseBytes     = 65536 + 16384
)

// Sentinels an Owner wraps with the matching identity error so the routes can
// answer the specific code.
var (
	// ErrCatalogMoved marks a refusal because the catalog moved after the
	// decision (409 catalog_moved).
	ErrCatalogMoved = errors.New("platformhttp: catalog moved")
	// ErrActorMoved marks a refusal because the administrator's authority
	// moved after the decision (409 actor_moved).
	ErrActorMoved = errors.New("platformhttp: actor authority moved")
	// ErrSessionRefused marks a refusal by the in-Work session recheck (403).
	ErrSessionRefused = errors.New("platformhttp: session refused")
	// ErrConfiguration marks a deployment configuration error, such as a
	// receipt policy that refuses the drain (503 configuration_error).
	ErrConfiguration = errors.New("platformhttp: configuration error")
)

// StatementResult is a created or replaced statement. AffectedRoles is set
// for an update only.
type StatementResult struct {
	Statement     authorization.VersionedPermissionStatement
	AffectedRoles []authorization.RoleID
	PolicyVersion authorization.Revision
}

// RoleImpact is a role update's effect on its holders.
type RoleImpact struct {
	AddedStatements      []authorization.StatementID
	RemovedStatements    []authorization.StatementID
	Assignments          int
	AssignmentsTruncated bool
}

// RoleResult is a created or replaced role; Impact is set for an update only.
type RoleResult struct {
	Role          authorization.Role
	Impact        *RoleImpact
	PolicyVersion authorization.Revision
}

// DeletionResult is one delete step. Phase is retiring, draining or deleted;
// DrainBlock is none, replacement_retired or receipt_policy.
type DeletionResult struct {
	Phase            string
	Holders          int
	HoldersTruncated bool
	Rewritten        int
	BlockedTenants   int
	DrainBlock       string
	DetachedRoles    []authorization.RoleID
	PolicyVersion    authorization.Revision
}

// Owner is the native platform catalog owner. Each call must recheck the
// admission's session and stored synchronizer inside every protected Work it
// runs and compare RequestIntent of the request it executes with
// admission.Intent(), never trusting this route alone, and must never run
// without that recheck. Errors use identity's error types, wrapping this
// package's sentinels where they apply; a delete step that stops may return
// its progress together with the error.
type Owner interface {
	CreateStatement(context.Context, StatementCreate, session.PlatformAdminAdmission) (StatementResult, error)
	UpdateStatement(context.Context, StatementUpdate, session.PlatformAdminAdmission) (StatementResult, error)
	DeleteStatement(context.Context, StatementDelete, session.PlatformAdminAdmission) (DeletionResult, error)
	CreateRole(context.Context, RoleCreate, session.PlatformAdminAdmission) (RoleResult, error)
	UpdateRole(context.Context, RoleUpdate, session.PlatformAdminAdmission) (RoleResult, error)
	DeleteRole(context.Context, RoleDelete, session.PlatformAdminAdmission) (DeletionResult, error)
}

// AdminRate is the shared rate.admin quota. Nil error admits; ErrRateLimited
// carries 1..60 whole seconds.
type AdminRate interface {
	Configured() bool
	AdmitAuthorizationAdministration(context.Context, identityhttp.NetworkFacts, string, identity.UserID) (time.Duration, error)
}

// Config selects the routes. Network and TrustedOrigins are copied; Sessions,
// Owner and AdminRate are borrowed and must outlive concurrent requests.
// FreshAdminMaximumAge bounds the administrator's TOTP confirmation age,
// 0 meaning session.PlatformAdminMaximumAge; it may not exceed it.
type Config struct {
	Network              identityhttp.NetworkConfig
	Sessions             *session.SessionService
	Cookie               session.CookiePolicy
	Now                  func() time.Time
	MaximumDuration      time.Duration
	ControlPlaneTenantID identity.TenantID
	FreshAdminMaximumAge time.Duration
	Owner                Owner
	AdminRate            AdminRate
	CSRFKey              session.CSRFKey
	TrustedOrigins       []identityhttp.Origin
}

// NewFeature builds all six platform catalog routes.
func NewFeature(c Config) (identityhttp.Feature, error) {
	if c.FreshAdminMaximumAge == 0 {
		c.FreshAdminMaximumAge = session.PlatformAdminMaximumAge
	}
	if c.Sessions == nil || !c.Sessions.Configured() || c.Now == nil || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second || c.ControlPlaneTenantID == "" || c.FreshAdminMaximumAge < 0 || c.FreshAdminMaximumAge > session.PlatformAdminMaximumAge || missing(c.Owner) || missing(c.AdminRate) || !c.AdminRate.Configured() || c.CSRFKey.Version() == 0 || len(c.TrustedOrigins) == 0 {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	var operations []identityhttp.OperationDescriptor
	for i, route := range platformRoutes() {
		op, err := operationDescriptor(c, route, i == 0)
		if err != nil {
			return identityhttp.Feature{}, err
		}
		operations = append(operations, op)
	}
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/reference", Operations: operations})
}

func missing(owner any) bool {
	if owner == nil {
		return true
	}
	v := reflect.ValueOf(owner)
	nillable := v.Kind() == reflect.Pointer || v.Kind() == reflect.Chan || v.Kind() == reflect.Func || v.Kind() == reflect.Map || v.Kind() == reflect.Slice || v.Kind() == reflect.Interface
	return nillable && v.IsNil()
}

func bytesReader(b []byte) io.Reader { return bytes.NewReader(b) }
