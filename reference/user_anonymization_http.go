package reference

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

// HTTPUserAnonymizationConfiguration selects the keyed pending admission route.
// Supply exact mapped HTTPS origins. If another selected feature owns the
// shared administrative quota, leave AdminNamespace, AdminKey and Denied unset.
type HTTPUserAnonymizationConfiguration struct {
	TrustedOrigins []identityhttp.Origin
	AdminNamespace string
	AdminKey       [32]byte
	Denied         func(context.Context, organizationhttp.AdminRateEvent) error
}

// Format withholds the administrative quota key and config provenance.
func (HTTPUserAnonymizationConfiguration) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.HTTPUserAnonymizationConfiguration(redacted)"))
}

// MarshalJSON disables implicit configuration export.
func (HTTPUserAnonymizationConfiguration) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// MarshalText disables implicit configuration export via text or map keys.
func (HTTPUserAnonymizationConfiguration) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

type userAnonymizationHTTPState struct {
	origins   []identityhttp.Origin
	cookie    string
	duration  time.Duration
	admin     *organizationhttp.AdminRateLimiter
	ownsAdmin bool
}

func composeUserAnonymizationHTTP(c StoreConfiguration, native *userAnonymizationState, rate *httpRateState, candidates []*organizationhttp.AdminRateLimiter) error {
	h := c.HTTPUserAnonymization
	if h == nil {
		return nil
	}
	invalid := identity.InvalidInputError{Field: "reference_http_user_anonymization"}
	if native == nil || native.http != nil || c.PasswordSignin == nil || c.PasswordVerification == nil || c.HTTPRate == nil || rate == nil {
		return invalid
	}
	cookie, err := c.PasswordSignin.Native.Issuance.Cookie.DeletionAttributes()
	if err != nil {
		return invalid
	}
	selected := &userAnonymizationHTTPState{origins: slices.Clone(h.TrustedOrigins), cookie: cookie.Name, duration: c.PasswordVerification.Native.Coordinator.MaximumDuration}
	selected.admin, selected.ownsAdmin, err = selectReferenceAdminRate(organizationhttp.AdminRateConfig{
		Shared: rate.backend, Namespace: h.AdminNamespace, Key: h.AdminKey, Denied: h.Denied,
		Now: time.Now, MaximumDuration: c.HTTPRate.MaximumDuration,
	}, candidates)
	if err != nil {
		return invalid
	}
	native.http = selected
	return nil
}

func (n *userAnonymizationState) closeHTTP() {
	if n != nil && n.http != nil && n.http.ownsAdmin {
		_ = n.http.admin.Close()
	}
}

func (s *Server) userAnonymizationHTTPFeature(network identityhttp.NetworkConfig) (*identityhttp.Feature, error) {
	n := s.state.features.userAnonymization
	if n == nil || n.http == nil {
		return nil, nil
	}
	preAuth := s.state.features.httpPreAuth
	if preAuth == nil || preAuth.device == nil {
		return nil, identity.InvalidInputError{Field: "reference_http_user_anonymization"}
	}
	h := n.http
	feature, err := sessionhttp.NewAdminUserAnonymizeFeature(sessionhttp.AdminUserAnonymizeConfig{
		Network: network, TrustedOrigins: h.origins, OriginalCookieName: h.cookie, Native: httpUserAnonymizationOwner{state: s.state}, Rate: h.admin, MaximumDuration: h.duration,
		Device: *preAuth.device, Now: n.clock.Now,
	})
	if err != nil {
		return nil, err
	}
	return &feature, nil
}

type httpUserAnonymizationOwner struct{ state *storeState }

func (s httpUserAnonymizationOwner) AnonymizeUserWithAdmission(ctx context.Context, input sessionhttp.AdminUserAnonymizeInput, admit func(context.Context, identity.UserID) error) (result identity.CommandResult, err error) {
	defer func() {
		if recover() != nil {
			result, err = identity.CommandResult{}, identity.UnavailableError{}
		}
	}()
	if admit == nil {
		return result, identity.UnavailableError{}
	}
	owner := UserAnonymizationService{state: s.state}
	return owner.requestKeyed(ctx, AdminUserAnonymizeKeyRequest{
		IdempotencyKey: input.IdempotencyKey, TenantID: input.TenantID, TargetID: input.UserID, Reason: input.Reason, Password: input.Password, Network: input.Network, Device: input.Device,
	}, AdminUserAnonymizeSession{Cookie: input.Bearer, CSRF: input.CSRF}, admit)
}

func (n *userAnonymizationState) authorizeKeyedAnonymizationTransport(ctx context.Context, caller authorization.DecisionContext) error {
	// Apply the same current target policy before the transport quota. Native
	// key resolution checks it again before any durable key admission.
	admission := caller.Clone()
	admission.Request.Resource.Attributes = authorization.Attributes{
		"identity.command.read-admission": authorization.BoolValue(true),
		"identity.command.recovery":       authorization.BoolValue(false),
		"identity.command.id":             authorization.StringValue(""),
		"identity.command.record-id":      authorization.StringValue(""),
		"identity.command.link-mode":      authorization.StringValue("0"),
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	decision, err := n.authorizer.Decide(ctx, admission)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		return identity.UnavailableError{}
	}
	if decision.Outcome != authorization.Allow || decision.Revision != caller.PolicyRevision {
		return identity.ForbiddenError{}
	}
	return nil
}
