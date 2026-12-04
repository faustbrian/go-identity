package reference

import (
	"context"
	"fmt"
	"slices"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

// HTTPAuditRetentionPolicyUpdateConfiguration explicitly selects the keyed
// browser operation over the native Audit policy operator. Leave quota
// settings empty when an already selected feature owns the shared limiter.
type HTTPAuditRetentionPolicyUpdateConfiguration struct {
	TrustedOrigins []identityhttp.Origin
	AdminNamespace string
	AdminKey       [32]byte
	Denied         func(context.Context, organizationhttp.AdminRateEvent) error
}

func (HTTPAuditRetentionPolicyUpdateConfiguration) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("reference.HTTPAuditRetentionPolicyUpdateConfiguration(redacted)"))
}

func (HTTPAuditRetentionPolicyUpdateConfiguration) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (HTTPAuditRetentionPolicyUpdateConfiguration) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

type auditRetentionPolicyHTTPState struct {
	origins   []identityhttp.Origin
	cookie    string
	duration  time.Duration
	admin     *organizationhttp.AdminRateLimiter
	ownsAdmin bool
}

func (h *auditRetentionPolicyHTTPState) close() {
	if h != nil && h.ownsAdmin {
		h.admin.Close()
	}
}

func validateAuditRetentionPolicyHTTPSelection(c StoreConfiguration) error {
	if c.HTTPAuditRetentionPolicyUpdate == nil {
		return nil
	}
	if c.AuditRetentionPolicyAdministration == nil || c.HTTPRate == nil {
		return identity.InvalidInputError{Field: "reference_http_audit_retention_policy_update"}
	}
	return nil
}

func composeAuditRetentionPolicyHTTP(c StoreConfiguration, rate *httpRateState, candidates []*organizationhttp.AdminRateLimiter) (*auditRetentionPolicyHTTPState, error) {
	h := c.HTTPAuditRetentionPolicyUpdate
	if h == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_http_audit_retention_policy_update"}
	if c.AuditRetentionPolicyAdministration == nil || c.PasswordSignin == nil || c.OTP == nil || c.HTTPRate == nil || rate == nil {
		return nil, invalid
	}
	cookie, err := c.PasswordSignin.Native.Issuance.Cookie.DeletionAttributes()
	if err != nil {
		return nil, invalid
	}
	options := organizationhttp.AdminRateConfig{Shared: rate.backend, Namespace: h.AdminNamespace, Key: h.AdminKey,
		Denied: h.Denied, Now: time.Now, MaximumDuration: c.HTTPRate.MaximumDuration}
	admin, own, err := selectReferenceAdminRate(options, candidates)
	if err != nil {
		return nil, invalid
	}
	return &auditRetentionPolicyHTTPState{origins: slices.Clone(h.TrustedOrigins), cookie: cookie.Name,
		duration: c.OTP.Coordinator.MaximumDuration, admin: admin, ownsAdmin: own}, nil
}

func (s *Server) auditRetentionPolicyUpdateFeature(network identityhttp.NetworkConfig) (*identityhttp.Feature, error) {
	h := s.state.features.auditPolicyHTTP
	if h == nil {
		return nil, nil
	}
	op, err := sessionhttp.NewAuditRetentionPolicyUpdateOperation(sessionhttp.AuditRetentionPolicyUpdateConfig{
		Network: network, TrustedOrigins: h.origins, OriginalCookieName: h.cookie,
		Native: httpAuditRetentionPolicyOwner{features: FeatureSet{state: s.state}}, Rate: h.admin, MaximumDuration: h.duration,
	})
	if err != nil {
		return nil, err
	}
	feature, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/reference", Operations: []identityhttp.OperationDescriptor{op}})
	if err != nil {
		return nil, err
	}
	return &feature, nil
}

type httpAuditRetentionPolicyOwner struct{ features FeatureSet }

func (s httpAuditRetentionPolicyOwner) UpdateAuditRetentionPolicyWithAdmission(ctx context.Context, input sessionhttp.AuditRetentionPolicyUpdateInput, admit func(context.Context, identity.UserID) error) (sessionhttp.AuditRetentionPolicyUpdateResult, error) {
	if admit == nil {
		return sessionhttp.AuditRetentionPolicyUpdateResult{}, identity.InvalidInputError{Field: "audit_retention_policy_admission"}
	}
	result, err := s.features.auditRetentionPolicyUpdate(ctx, AuditRetentionPolicyUpdateRequest{
		TenantID: input.TenantID, Bearer: input.Bearer, CSRF: input.CSRF, IdempotencyKey: input.Key,
		ExpectedPolicyVersion: input.ExpectedPolicyVersion, StandardDuration: input.StandardDuration, ProtectedDuration: input.ProtectedDuration,
		Reason: input.Reason, EffectiveBoundary: input.EffectiveBoundary,
	}, admit)
	if err != nil {
		return sessionhttp.AuditRetentionPolicyUpdateResult{}, err
	}
	return sessionhttp.AuditRetentionPolicyUpdateResult{PolicyVersion: result.PolicyVersion, AuditID: result.AuditID}, nil
}
