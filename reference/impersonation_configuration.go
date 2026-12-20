package reference

import (
	"context"
	"fmt"
	"slices"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	"github.com/faustbrian/go-identity/impersonation"
	impersonationpg "github.com/faustbrian/go-identity/impersonation/postgres"
	"github.com/faustbrian/go-identity/password"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

// ImpersonationConfiguration opts into native grant request, independent
// approval and child use. The graph owns ordinary password-plus-TOTP
// sessions, policy authority, counters, journal, audit and outbox. EnvelopeKey
// names retained custody in ReferenceDependencies.EnvelopeKeys.
type ImpersonationConfiguration struct {
	Policy      impersonation.Policy
	Activation  impersonationpg.ActivationConfig
	EnvelopeKey string
	// Denial adds terminal pending-grant denial and its migration history.
	// It does not expose an HTTP route.
	Denial bool
	// Typed configures optional Go-only custody and private result disclosure.
	Typed *ImpersonationTypedConfiguration
	// Inventory enables the audited administrative Go-only grant listing.
	Inventory *ImpersonationInventoryConfiguration
}

func (ImpersonationConfiguration) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.ImpersonationConfiguration(redacted)"))
}
func (ImpersonationConfiguration) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// ImpersonationInventoryConfiguration uses the graph's primary audit store
// for the Go-only grant inventory. Generate an independent cursor key; the
// audit budget must fit within the native impersonation operation deadline.
type ImpersonationInventoryConfiguration struct {
	CursorKey            [32]byte
	AuditMaximumDuration time.Duration
	// Search selects the exact actor/target search indexes in Reference Plan
	// and Apply. Its transactional build is for offline installation only.
	Search bool
}

func (ImpersonationInventoryConfiguration) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.ImpersonationInventoryConfiguration(redacted)"))
}
func (ImpersonationInventoryConfiguration) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (ImpersonationInventoryConfiguration) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// ImpersonationTypedConfiguration selects Go-only keyed operations and
// separately authorized access to private history. For each keyed operation,
// leave its custody unset here when using the corresponding HTTP selection:
// both consumers then share that selection's native owner and key history.
// PrivateAuthorization is optional and never changes the HTTP projection.
type ImpersonationTypedConfiguration struct {
	KeyedRequest         *impersonationpg.KeyedRequestCustody
	KeyedApproval        *impersonationpg.KeyedApprovalCustody
	KeyedStart           *impersonationpg.KeyedStartCustody
	PrivateAuthorization authorization.Service
}

func (ImpersonationTypedConfiguration) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.ImpersonationTypedConfiguration(redacted)"))
}
func (ImpersonationTypedConfiguration) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (ImpersonationTypedConfiguration) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// HTTPImpersonationConfiguration opts into paired HTTPS Start and Stop with
// exact allowed origins. The original cookie name comes from the login owner.
// KeyedStart supplies separate retained request-intent envelope keys.
// Reuse a selected administrative quota or supply all three quota fields.
type HTTPImpersonationConfiguration struct {
	TrustedOrigins []identityhttp.Origin
	KeyedStart     impersonationpg.KeyedStartCustody
	AdminNamespace string
	AdminKey       [32]byte
	Denied         func(context.Context, organizationhttp.AdminRateEvent) error
}

func (HTTPImpersonationConfiguration) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.HTTPImpersonationConfiguration(redacted)"))
}
func (HTTPImpersonationConfiguration) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// HTTPImpersonationDirectConfiguration opts into direct HTTPS Start and Stop.
// Use the same administrative quota as other features; otherwise provide all
// three quota fields. Denied durably audits a rejected admission.
type HTTPImpersonationDirectConfiguration struct {
	TrustedOrigins []identityhttp.Origin
	KeyedStart     impersonationpg.KeyedStartCustody
	AdminNamespace string
	AdminKey       [32]byte
	Denied         func(context.Context, organizationhttp.AdminRateEvent) error
}

func (HTTPImpersonationDirectConfiguration) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.HTTPImpersonationDirectConfiguration(redacted)"))
}

func (HTTPImpersonationDirectConfiguration) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (HTTPImpersonationDirectConfiguration) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// HTTPImpersonationDenialConfiguration selects the independent HTTPS Deny
// route. With Start/Stop, omit TrustedOrigins to share its origin policy.
// With an existing administrative quota owner, leave AdminNamespace, AdminKey
// and Denied unset to borrow that owner; otherwise supply all three. Denied
// must durably audit the rejection within the shared admission budget.
type HTTPImpersonationDenialConfiguration struct {
	TrustedOrigins []identityhttp.Origin
	AdminNamespace string
	AdminKey       [32]byte
	Denied         func(context.Context, organizationhttp.AdminRateEvent) error
}

func (HTTPImpersonationDenialConfiguration) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.HTTPImpersonationDenialConfiguration(redacted)"))
}
func (HTTPImpersonationDenialConfiguration) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (HTTPImpersonationDenialConfiguration) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// HTTPImpersonationQuorumConfiguration selects only the fresh administrator
// quorum read. It requires the complete native Denial history. Leave the
// quota fields unset when Deny or another administrative owner already
// configures the shared quota; otherwise provide all three fields.
type HTTPImpersonationQuorumConfiguration struct {
	AdminNamespace string
	AdminKey       [32]byte
	Denied         func(context.Context, organizationhttp.AdminRateEvent) error
}

func (HTTPImpersonationQuorumConfiguration) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.HTTPImpersonationQuorumConfiguration(redacted)"))
}
func (HTTPImpersonationQuorumConfiguration) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (HTTPImpersonationQuorumConfiguration) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// HTTPImpersonationRevocationConfiguration selects grant revocation without
// enabling Start, Stop, Deny, or Quorum. Omit TrustedOrigins when Start/Stop or
// Deny already owns that policy. Use the existing administrative quota when
// configured; otherwise supply all three quota fields. Denied must durably
// audit a rejected admission within the shared quota budget.
type HTTPImpersonationRevocationConfiguration struct {
	TrustedOrigins []identityhttp.Origin
	AdminNamespace string
	AdminKey       [32]byte
	Denied         func(context.Context, organizationhttp.AdminRateEvent) error
}

func (HTTPImpersonationRevocationConfiguration) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.HTTPImpersonationRevocationConfiguration(redacted)"))
}
func (HTTPImpersonationRevocationConfiguration) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (HTTPImpersonationRevocationConfiguration) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// HTTPImpersonationRequestConfiguration opts into keyed pending requests only.
// Omit TrustedOrigins and quota fields when their owners are already selected.
// Otherwise set the origins and all three quota fields. Denied must durably
// audit quota rejection; KeyedRequest owns the original binding's keys.
type HTTPImpersonationRequestConfiguration struct {
	TrustedOrigins []identityhttp.Origin
	AdminNamespace string
	AdminKey       [32]byte
	Denied         func(context.Context, organizationhttp.AdminRateEvent) error
	KeyedRequest   impersonationpg.KeyedRequestCustody
}

func (HTTPImpersonationRequestConfiguration) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.HTTPImpersonationRequestConfiguration(redacted)"))
}
func (HTTPImpersonationRequestConfiguration) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (HTTPImpersonationRequestConfiguration) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// HTTPImpersonationApprovalConfiguration opts into keyed reviewer approval.
// Omit origins and quota fields when earlier selections own them; otherwise
// supply origins and all quota fields. Keep the approval custody keys while
// their original command results remain recoverable.
type HTTPImpersonationApprovalConfiguration struct {
	TrustedOrigins []identityhttp.Origin
	AdminNamespace string
	AdminKey       [32]byte
	Denied         func(context.Context, organizationhttp.AdminRateEvent) error
	KeyedApproval  impersonationpg.KeyedApprovalCustody
}

func (HTTPImpersonationApprovalConfiguration) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.HTTPImpersonationApprovalConfiguration(redacted)"))
}
func (HTTPImpersonationApprovalConfiguration) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (HTTPImpersonationApprovalConfiguration) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

type impersonationState struct {
	native            *impersonationpg.Service
	keyed             *impersonationpg.KeyedStartService
	keyedRequest      *impersonationpg.KeyedRequestService
	keyedApproval     *impersonationpg.KeyedApprovalService
	private           impersonationPrivateResults
	inventory         *impersonationpg.GrantInventoryService
	inventorySearch   bool
	origins           []identityhttp.Origin
	cookie            string
	denial            bool
	direct            bool
	httpStart         bool
	httpRequest       bool
	httpApproval      bool
	httpDeny          bool
	httpQuorum        bool
	httpRevoke        bool
	admin             *organizationhttp.AdminRateLimiter
	ownsAdmin         bool
	requiredApprovals int
}

func (s *impersonationState) close() {
	if s != nil && s.ownsAdmin {
		_ = s.admin.Close()
	}
}

func validateImpersonationSelection(c StoreConfiguration) error {
	if c.Impersonation == nil && c.HTTPImpersonation == nil && c.HTTPImpersonationDirect == nil && c.HTTPImpersonationDenial == nil &&
		c.HTTPImpersonationQuorum == nil && c.HTTPImpersonationRevocation == nil && c.HTTPImpersonationRequest == nil && c.HTTPImpersonationApproval == nil {
		return nil
	}
	if c.Impersonation == nil || c.OTP == nil || c.Delivery == nil || c.Session == nil || c.PasswordSignin == nil ||
		c.PasswordSignin.TOTP == nil || c.PasswordSignin.Native.Transport != password.CookieSignin ||
		c.ProviderDiscovery != nil || c.OAuthWorkload != nil || c.Passkey != nil && c.Passkey.Standalone != nil {
		return identity.InvalidInputError{Field: "reference_impersonation"}
	}
	direct := c.Impersonation.Policy.AllowsDirectActivation()
	if direct && (c.HTTPImpersonation != nil || c.HTTPImpersonationDenial != nil || c.HTTPImpersonationRequest != nil || c.HTTPImpersonationApproval != nil) {
		return identity.InvalidInputError{Field: "reference_impersonation_direct_policy"}
	}
	if typed := c.Impersonation.Typed; typed != nil {
		if typed.KeyedStart != nil && (c.HTTPImpersonation != nil || c.HTTPImpersonationDirect != nil) ||
			typed.KeyedRequest != nil && (direct || c.HTTPImpersonationRequest != nil) ||
			typed.KeyedApproval != nil && (direct || c.HTTPImpersonationApproval != nil) {
			return identity.InvalidInputError{Field: "reference_impersonation_typed_custody"}
		}
	}
	if c.HTTPImpersonationDirect != nil && (!direct || c.HTTPRate == nil) {
		return identity.InvalidInputError{Field: "reference_http_impersonation_direct"}
	}
	if c.HTTPImpersonation != nil && c.HTTPRate == nil {
		return identity.InvalidInputError{Field: "reference_http_impersonation"}
	}
	if c.HTTPImpersonationDenial != nil && (!c.Impersonation.Denial || c.HTTPRate == nil) {
		return identity.InvalidInputError{Field: "reference_http_impersonation_denial"}
	}
	if c.HTTPImpersonationQuorum != nil && (!direct && !c.Impersonation.Denial || c.HTTPRate == nil) {
		return identity.InvalidInputError{Field: "reference_http_impersonation_quorum"}
	}
	if c.HTTPImpersonationRevocation != nil && c.HTTPRate == nil {
		return identity.InvalidInputError{Field: "reference_http_impersonation_revocation"}
	}
	if c.HTTPImpersonationRequest != nil && c.HTTPRate == nil {
		return identity.InvalidInputError{Field: "reference_http_impersonation_request"}
	}
	if c.HTTPImpersonationApproval != nil && c.HTTPRate == nil {
		return identity.InvalidInputError{Field: "reference_http_impersonation_approval"}
	}
	if c.Impersonation.Policy.RequiredApprovals() > 1 && !c.Impersonation.Denial {
		return identity.InvalidInputError{Field: "reference_impersonation_configurable_quorum"}
	}
	if c.Impersonation.Inventory != nil && !direct && !c.Impersonation.Denial {
		return identity.InvalidInputError{Field: "reference_impersonation_inventory"}
	}
	return nil
}

func composeImpersonation(c StoreConfiguration, d ReferenceDependencies, sessions *sessionState, crypto *envelope.Service) (*impersonationState, error) {
	n := c.Impersonation
	if n == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_impersonation"}
	if sessions == nil || n.Policy.Version() != c.OTP.RequestKeys.Policy.PolicyVersion {
		return nil, invalid
	}
	login := c.PasswordSignin.Native
	counterConfig := c.PasswordSignin.TOTP.Counters
	counters, err := riskpg.NewRepository(counterConfig)
	if err != nil {
		return nil, identity.InvalidInputError{Field: "reference_impersonation_counters"}
	}
	audit, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		return nil, err
	}
	lifecycle, err := lifecyclepg.NewContributor()
	if err != nil {
		return nil, err
	}
	// The retained session state intentionally drops key and reader inputs
	// after composition. Derive this narrow primary reader from the same
	// validated source, not from the retained cookie-only configuration.
	ordinary := c.Session.Native
	validation := ordinary.Validation
	validation.Clock = ordinary.Execution.Clock
	nativeConfig := impersonationpg.Config{
		Policy: n.Policy, Authorization: c.OTP.RequestKeys.Policy.Authorization,
		Session: sessionpg.SessionServiceConfig{Repository: ordinary.Execution.Repository, Profile: login.Profile, Validation: validation},
		CSRFKey: login.CSRFKey, Risk: counters, Audit: audit, Lifecycle: lifecycle,
		Envelopes: crypto, EnvelopeKey: n.EnvelopeKey, Coordinator: c.OTP.Coordinator,
	}
	newNative := impersonationpg.NewServiceWithSelfStop
	required := n.Policy.RequiredApprovals()
	direct := n.Policy.AllowsDirectActivation()
	if direct {
		newNative = impersonationpg.NewServiceWithDirectStart
	} else if required > 1 {
		newNative = impersonationpg.NewServiceWithConfigurableQuorum
	} else if n.Denial {
		newNative = impersonationpg.NewServiceWithDenial
	}
	native, err := newNative(d.PostgreSQL, nativeConfig, n.Activation)
	if err != nil {
		return nil, fmt.Errorf("reference impersonation native owner: %w", err)
	}
	owner := &impersonationState{native: native, denial: n.Denial || direct, direct: direct, requiredApprovals: required}
	if err := composeImpersonationKeyed(c, owner); err != nil {
		return nil, err
	}
	if n.Typed != nil && n.Typed.PrivateAuthorization != nil {
		if err := owner.configurePrivateResults(n.Typed.PrivateAuthorization); err != nil {
			return nil, fmt.Errorf("reference impersonation private results: %w", err)
		}
	}
	if selected := n.Inventory; selected != nil {
		sink, err := auditpg.New(d.PostgreSQL.Raw(), auditpg.Config{})
		if err != nil {
			return nil, identity.InvalidInputError{Field: "reference_impersonation_inventory_audit"}
		}
		owner.inventory, err = impersonationpg.NewGrantInventoryService(native, impersonationpg.GrantInventoryConfig{
			CursorKey: selected.CursorKey, AuditSink: sink, AuditMaximumDuration: selected.AuditMaximumDuration, Search: selected.Search,
		})
		if err != nil {
			return nil, fmt.Errorf("reference impersonation inventory: %w", err)
		}
		owner.inventorySearch = selected.Search
	}
	if c.HTTPImpersonation == nil && c.HTTPImpersonationDirect == nil && c.HTTPImpersonationDenial == nil && c.HTTPImpersonationQuorum == nil &&
		c.HTTPImpersonationRevocation == nil && c.HTTPImpersonationRequest == nil && c.HTTPImpersonationApproval == nil {
		return owner, nil
	}
	cookie, err := login.Issuance.Cookie.DeletionAttributes()
	if err != nil {
		return nil, identity.InvalidInputError{Field: "reference_http_impersonation"}
	}
	owner.cookie = cookie.Name
	return owner, nil
}

func composeImpersonationKeyed(c StoreConfiguration, owner *impersonationState) error {
	var startCustody *impersonationpg.KeyedStartCustody
	var requestCustody *impersonationpg.KeyedRequestCustody
	var approvalCustody *impersonationpg.KeyedApprovalCustody
	if typed := c.Impersonation.Typed; typed != nil {
		startCustody, requestCustody, approvalCustody = typed.KeyedStart, typed.KeyedRequest, typed.KeyedApproval
	}
	if transport := c.HTTPImpersonation; transport != nil {
		owner.origins, owner.httpStart, startCustody = slices.Clone(transport.TrustedOrigins), true, &transport.KeyedStart
	} else if transport := c.HTTPImpersonationDirect; transport != nil {
		owner.origins, owner.httpStart, startCustody = slices.Clone(transport.TrustedOrigins), true, &transport.KeyedStart
	}
	if owner.httpStart && len(owner.origins) == 0 {
		return identity.InvalidInputError{Field: "reference_http_impersonation"}
	}
	if startCustody != nil {
		keyed, err := impersonationpg.NewKeyedStartService(owner.native, c.OTP.RequestKeys, *startCustody)
		if err != nil {
			return fmt.Errorf("reference impersonation keyed start owner: %w", err)
		}
		owner.keyed = keyed
	}
	if transport := c.HTTPImpersonationRequest; transport != nil {
		owner.httpRequest, requestCustody = true, &transport.KeyedRequest
	}
	if requestCustody != nil {
		request, err := impersonationpg.NewKeyedRequestService(owner.native, c.OTP.RequestKeys, *requestCustody)
		if err != nil {
			return fmt.Errorf("reference impersonation keyed request owner: %w", err)
		}
		owner.keyedRequest = request
	}
	if transport := c.HTTPImpersonationApproval; transport != nil {
		owner.httpApproval, approvalCustody = true, &transport.KeyedApproval
	}
	if approvalCustody != nil {
		approval, err := impersonationpg.NewKeyedApprovalService(owner.native, c.OTP.RequestKeys, *approvalCustody)
		if err != nil {
			return fmt.Errorf("reference impersonation keyed approval owner: %w", err)
		}
		owner.keyedApproval = approval
	}
	return nil
}

func composeImpersonationAdminHTTP(c StoreConfiguration, owner *impersonationState, rate *httpRateState, org *organizationHTTPState, directory *directorySyncState, scim *managedSCIMCreateState) error {
	deny, quorum := c.HTTPImpersonationDenial, c.HTTPImpersonationQuorum
	revoke, request := c.HTTPImpersonationRevocation, c.HTTPImpersonationRequest
	approval := c.HTTPImpersonationApproval
	directStart := owner != nil && owner.direct && owner.httpStart
	approvedStart := owner != nil && !owner.direct && owner.httpStart
	if !directStart && !approvedStart && deny == nil && quorum == nil && revoke == nil && request == nil && approval == nil {
		return nil
	}
	invalid := identity.InvalidInputError{Field: "reference_http_impersonation_denial"}
	if directStart {
		invalid.Field = "reference_http_impersonation_direct"
	} else if approvedStart {
		invalid.Field = "reference_http_impersonation"
	} else if deny == nil && quorum != nil {
		invalid.Field = "reference_http_impersonation_quorum"
	} else if deny == nil && revoke != nil {
		invalid.Field = "reference_http_impersonation_revocation"
	} else if deny == nil && request != nil {
		invalid.Field = "reference_http_impersonation_request"
	} else if deny == nil {
		invalid.Field = "reference_http_impersonation_approval"
	}
	if owner == nil || c.HTTPRate == nil || rate == nil || (deny != nil || quorum != nil) && !owner.denial {
		return invalid
	}
	options := organizationhttp.AdminRateConfig{Shared: rate.backend, Now: time.Now, MaximumDuration: c.HTTPRate.MaximumDuration}
	if directStart {
		start := c.HTTPImpersonationDirect
		options.Namespace, options.Key, options.Denied = start.AdminNamespace, start.AdminKey, start.Denied
	} else if approvedStart {
		start := c.HTTPImpersonation
		options.Namespace, options.Key, options.Denied = start.AdminNamespace, start.AdminKey, start.Denied
	}
	quotaSupplied := func() bool { return options.Namespace != "" || options.Key != ([32]byte{}) || options.Denied != nil }
	if deny != nil {
		if !owner.httpStart {
			if len(deny.TrustedOrigins) == 0 {
				return invalid
			}
			owner.origins = slices.Clone(deny.TrustedOrigins)
		} else if len(deny.TrustedOrigins) != 0 {
			return invalid
		}
		if !quotaSupplied() {
			options.Namespace, options.Key, options.Denied = deny.AdminNamespace, deny.AdminKey, deny.Denied
		} else if deny.AdminNamespace != "" || deny.AdminKey != ([32]byte{}) || deny.Denied != nil {
			return invalid
		}
	}
	if quorum != nil {
		if deny == nil && !quotaSupplied() {
			options.Namespace, options.Key, options.Denied = quorum.AdminNamespace, quorum.AdminKey, quorum.Denied
		} else if quorum.AdminNamespace != "" || quorum.AdminKey != ([32]byte{}) || quorum.Denied != nil {
			return identity.InvalidInputError{Field: "reference_http_impersonation_quorum"}
		}
	}
	if revoke != nil {
		revokeInvalid := identity.InvalidInputError{Field: "reference_http_impersonation_revocation"}
		if len(owner.origins) == 0 {
			if len(revoke.TrustedOrigins) == 0 {
				return revokeInvalid
			}
			owner.origins = slices.Clone(revoke.TrustedOrigins)
		} else if len(revoke.TrustedOrigins) != 0 {
			return revokeInvalid
		}
		if deny == nil && quorum == nil && !quotaSupplied() {
			options.Namespace, options.Key, options.Denied = revoke.AdminNamespace, revoke.AdminKey, revoke.Denied
		} else if revoke.AdminNamespace != "" || revoke.AdminKey != ([32]byte{}) || revoke.Denied != nil {
			return revokeInvalid
		}
	}
	if request != nil {
		requestInvalid := identity.InvalidInputError{Field: "reference_http_impersonation_request"}
		if owner.keyedRequest == nil {
			return requestInvalid
		}
		if len(owner.origins) == 0 {
			if len(request.TrustedOrigins) == 0 {
				return requestInvalid
			}
			owner.origins = slices.Clone(request.TrustedOrigins)
		} else if len(request.TrustedOrigins) != 0 {
			return requestInvalid
		}
		if deny == nil && quorum == nil && revoke == nil && !quotaSupplied() {
			options.Namespace, options.Key, options.Denied = request.AdminNamespace, request.AdminKey, request.Denied
		} else if request.AdminNamespace != "" || request.AdminKey != ([32]byte{}) || request.Denied != nil {
			return requestInvalid
		}
	}
	if approval != nil {
		approvalInvalid := identity.InvalidInputError{Field: "reference_http_impersonation_approval"}
		if owner.keyedApproval == nil {
			return approvalInvalid
		}
		if len(owner.origins) == 0 {
			if len(approval.TrustedOrigins) == 0 {
				return approvalInvalid
			}
			owner.origins = slices.Clone(approval.TrustedOrigins)
		} else if len(approval.TrustedOrigins) != 0 {
			return approvalInvalid
		}
		if deny == nil && quorum == nil && revoke == nil && request == nil && !quotaSupplied() {
			options.Namespace, options.Key, options.Denied = approval.AdminNamespace, approval.AdminKey, approval.Denied
		} else if approval.AdminNamespace != "" || approval.AdminKey != ([32]byte{}) || approval.Denied != nil {
			return approvalInvalid
		}
	}
	var existing [3]*organizationhttp.AdminRateLimiter
	if org != nil {
		existing[0] = org.admin
	}
	if directory != nil {
		existing[1] = directory.admin
	}
	if scim != nil {
		existing[2] = scim.rate
	}
	var shared *organizationhttp.AdminRateLimiter
	for _, candidate := range existing {
		if candidate == nil {
			continue
		}
		if !candidate.Configured() || shared != nil && shared != candidate {
			return invalid
		}
		shared = candidate
	}
	if shared != nil {
		if options.Namespace != "" || options.Key != ([32]byte{}) || options.Denied != nil {
			return invalid
		}
		owner.admin = shared
	} else {
		admin, err := organizationhttp.NewAdminRateLimiter(options)
		if err != nil {
			return invalid
		}
		owner.admin, owner.ownsAdmin = admin, true
	}
	owner.httpDeny, owner.httpQuorum, owner.httpRevoke = deny != nil, quorum != nil, revoke != nil
	return nil
}
