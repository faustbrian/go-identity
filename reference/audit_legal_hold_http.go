package reference

import (
	"context"
	"fmt"
	"slices"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

// HTTPAuditLegalHoldConfiguration explicitly selects the three canonical
// legal-hold routes over the direct Go operator. Leave quota settings empty
// when an already selected feature owns the shared administrative limiter.
type HTTPAuditLegalHoldConfiguration struct {
	TrustedOrigins []identityhttp.Origin
	AdminNamespace string
	AdminKey       [32]byte
	Denied         func(context.Context, organizationhttp.AdminRateEvent) error
}

func (HTTPAuditLegalHoldConfiguration) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("reference.HTTPAuditLegalHoldConfiguration(redacted)"))
}

func (HTTPAuditLegalHoldConfiguration) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (HTTPAuditLegalHoldConfiguration) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

type auditLegalHoldHTTPState struct {
	origins   []identityhttp.Origin
	cookie    string
	duration  time.Duration
	admin     *organizationhttp.AdminRateLimiter
	ownsAdmin bool
}

func (h *auditLegalHoldHTTPState) close() {
	if h != nil && h.ownsAdmin {
		_ = h.admin.Close()
	}
}

func validateAuditLegalHoldHTTPSelection(c StoreConfiguration) error {
	if c.HTTPAuditLegalHold == nil {
		return nil
	}
	if c.AuditLegalHoldAdministration == nil || c.HTTPRate == nil {
		return identity.InvalidInputError{Field: "reference_http_audit_legal_hold"}
	}
	return nil
}

func composeAuditLegalHoldHTTP(c StoreConfiguration, rate *httpRateState, candidates []*organizationhttp.AdminRateLimiter) (*auditLegalHoldHTTPState, error) {
	h := c.HTTPAuditLegalHold
	if h == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_http_audit_legal_hold"}
	if c.AuditLegalHoldAdministration == nil || c.PasswordSignin == nil || c.OTP == nil || c.HTTPRate == nil || rate == nil {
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
	return &auditLegalHoldHTTPState{origins: slices.Clone(h.TrustedOrigins), cookie: cookie.Name,
		duration: c.OTP.Coordinator.MaximumDuration, admin: admin, ownsAdmin: own}, nil
}

func (s *Server) auditLegalHoldOperations(h *auditLegalHoldHTTPState, network identityhttp.NetworkConfig) ([]identityhttp.OperationDescriptor, error) {
	return sessionhttp.NewAuditLegalHoldOperations(sessionhttp.AuditLegalHoldConfig{
		Network: network, TrustedOrigins: h.origins, OriginalCookieName: h.cookie,
		Native: httpAuditLegalHoldOwner{features: FeatureSet{state: s.state}}, Rate: h.admin, MaximumDuration: h.duration,
	})
}

type httpAuditLegalHoldOwner struct{ features FeatureSet }

func (s httpAuditLegalHoldOwner) ChangeAuditLegalHoldWithAdmission(ctx context.Context, input sessionhttp.AuditLegalHoldInput, admit func(context.Context, identity.UserID) error) (sessionhttp.AuditLegalHoldResult, error) {
	if admit == nil {
		return sessionhttp.AuditLegalHoldResult{}, identity.InvalidInputError{Field: "audit_legal_hold_admission"}
	}
	operation := map[sessionhttp.AuditLegalHoldOperation]AuditLegalHoldOperation{
		sessionhttp.AuditLegalHoldCreate: AuditLegalHoldCreate, sessionhttp.AuditLegalHoldUpdate: AuditLegalHoldUpdate, sessionhttp.AuditLegalHoldRelease: AuditLegalHoldRelease,
	}[input.Operation]
	result, err := s.features.auditLegalHold(ctx, AuditLegalHoldRequest{
		Operation: operation, TenantID: input.TenantID, Bearer: input.Bearer, CSRF: input.CSRF, IdempotencyKey: input.Key,
		HoldID: input.HoldID, ExpectedVersion: input.ExpectedVersion, Authority: input.Authority, Reason: input.Reason,
		Scope:     auditpg.LegalHoldScope{RecordIDs: input.RecordIDs, RecordedFrom: input.RecordedFrom, RecordedBefore: input.RecordedBefore, Actions: input.Actions},
		ExpiresAt: input.ExpiresAt,
	}, admit)
	if err != nil {
		return sessionhttp.AuditLegalHoldResult{}, err
	}
	return sessionhttp.AuditLegalHoldResult{HoldID: result.HoldID, HoldVersion: result.HoldVersion, AuditID: result.AuditID}, nil
}

var _ sessionhttp.AuditLegalHoldRate = (*organizationhttp.AdminRateLimiter)(nil)
