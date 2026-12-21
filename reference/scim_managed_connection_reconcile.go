package reference

import (
	"fmt"
	"io"
	"slices"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	scimhttp "github.com/faustbrian/go-identity/http/scim"
	"github.com/faustbrian/go-identity/session"
	scim "github.com/faustbrian/go-scim"
	scimpg "github.com/faustbrian/go-scim/postgres"
)

const managedSCIMConnectionReconcileField = "reference_http_managed_scim_connection_reconcile"

// The native ManagedConnectionCookieReconciler accepts at most
// maximumManagedReconcileProjectionPage (128) in go-scim/postgres. This selected
// Reference owner must advertise that bound without changing portable HTTP or
// the original managed provisioning profile used for native cursor custody.
const managedSCIMConnectionReconcileMaximumItems = 128

// HTTPManagedSCIMConnectionReconcileConfiguration selects bounded dry-run
// inspection by default through the native managed connection owner. Native
// must retain the original managed provisioning profile and credential keys. The ordinary
// Reference session cookie and stored synchronizer keys establish the actor;
// current org:scim-reconcile authorization remains with Native.Authorization.
//
// Install the selected native retained-result migration before serving requests.
// MembershipWithdrawal instead selects one exact native membership withdrawal:
// Apply only, limit one, no cursor, without projection or identity mutation.
// Install its organization-owned effect history before serving that profile.
// Exact retries retain original native custody; no general dispatcher or
// alternate request journal is selected. AdminRate must be omitted
// when another selected feature already supplies the shared administrator rate.
type HTTPManagedSCIMConnectionReconcileConfiguration struct {
	Native               ManagedSCIMConnectionConfiguration
	TrustedOrigins       []identityhttp.Origin
	AdminRate            *ManagedSCIMCreateAdminConfiguration
	MembershipWithdrawal bool
	// GroupWithdrawal instead borrows one exact preadmitted SSO Group source
	// withdrawal. Apply profiles are mutually exclusive.
	GroupWithdrawal *ManagedSCIMGroupWithdrawalConfiguration
	// GroupRepair instead borrows one exact preadmitted SSO Group source
	// add/repair. Default dry-run and both withdrawal profiles remain separate.
	GroupRepair *ManagedSCIMGroupRepairConfiguration
}

func (HTTPManagedSCIMConnectionReconcileConfiguration) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "reference.HTTPManagedSCIMConnectionReconcileConfiguration(redacted)")
}

func (HTTPManagedSCIMConnectionReconcileConfiguration) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: managedSCIMConnectionReconcileField}
}

func (c HTTPManagedSCIMConnectionReconcileConfiguration) MarshalText() ([]byte, error) {
	return c.MarshalJSON()
}

type managedSCIMConnectionReconcileState struct {
	connection           *scimpg.ManagedConnectionService
	native               *scimpg.ManagedConnectionCookieReconciler
	admin                *organizationhttp.AdminRateLimiter
	ownsAdmin            bool
	cookie               session.CookiePolicy
	origins              []identityhttp.Origin
	limits               scim.Limits
	maximum              time.Duration
	membershipWithdrawal bool
	groupWithdrawal      bool
	groupRepair          bool
}

func (s *managedSCIMConnectionReconcileState) close() {
	if s != nil && s.ownsAdmin {
		_ = s.admin.Close()
	}
}

func (s *storeState) composeManagedSCIMConnectionReconcile(c StoreConfiguration, d ReferenceDependencies, sessions *sessionState, org *organizationState, candidates []*organizationhttp.AdminRateLimiter) (*managedSCIMConnectionReconcileState, error) {
	n := c.HTTPManagedSCIMConnectionReconcile
	if n == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: managedSCIMConnectionReconcileField}
	if c.Session == nil || c.HTTPRate == nil || s.httpRate == nil || len(n.TrustedOrigins) == 0 || len(n.TrustedOrigins) > 128 {
		return nil, invalid
	}
	cookie := c.Session.Native.Cookie
	if _, err := cookie.DeletionAttributes(); err != nil {
		return nil, invalid
	}
	native, err := composeManagedSCIMConnection(c, d, sessions, org, n.Native)
	if err != nil {
		return nil, invalid
	}
	reconciler, err := selectManagedSCIMConnectionReconciler(native, c.Session.CSRFKeys, n)
	if err != nil {
		return nil, invalid
	}
	options := organizationhttp.AdminRateConfig{
		Shared: s.httpRate.backend, Now: time.Now, MaximumDuration: c.HTTPRate.MaximumDuration,
	}
	if rate := n.AdminRate; rate != nil {
		options.Namespace, options.Key, options.Denied = rate.Namespace, rate.Key, rate.Denied
	}
	admin, own, err := selectReferenceAdminRate(options, candidates)
	if err != nil {
		return nil, invalid
	}
	limits := managedSCIMConnectionReconcileLimits(n.Native.Provisioning.Limits)
	if n.MembershipWithdrawal || n.GroupWithdrawal != nil || n.GroupRepair != nil {
		limits.PageMax, limits.PageDefault = 1, 1
	}
	return &managedSCIMConnectionReconcileState{
		connection: native, native: reconciler, admin: admin, ownsAdmin: own, cookie: cookie,
		origins: slices.Clone(n.TrustedOrigins), limits: limits, maximum: n.Native.MaximumDuration,
		membershipWithdrawal: n.MembershipWithdrawal,
		groupWithdrawal:      n.GroupWithdrawal != nil,
		groupRepair:          n.GroupRepair != nil,
	}, nil
}

func managedSCIMConnectionReconcileLimits(native scim.Limits) scim.Limits {
	native.PageMax = min(native.PageMax, managedSCIMConnectionReconcileMaximumItems)
	native.PageDefault = min(native.PageDefault, native.PageMax)
	return native
}

func (s *Server) managedSCIMConnectionReconcileFeature(network identityhttp.NetworkConfig) (identityhttp.Feature, error) {
	selected := s.state.features.httpManagedSCIMConnectionReconcile
	feature, err := scimhttp.NewManagedConnectionReconcileFeature(scimhttp.ManagedConnectionReconcileConfig{
		Network: network, Cookie: selected.cookie, TrustedOrigins: selected.origins,
		Reconciler: selected.native, AdminRate: selected.admin, Limits: selected.limits, MaximumDuration: selected.maximum,
		MembershipWithdrawal: selected.membershipWithdrawal || selected.groupWithdrawal,
		GroupSourceRepair:    selected.groupRepair,
	})
	if err != nil {
		return identityhttp.Feature{}, identity.InvalidInputError{Field: managedSCIMConnectionReconcileField}
	}
	return feature, nil
}
