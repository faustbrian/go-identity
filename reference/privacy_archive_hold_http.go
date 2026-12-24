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
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

// HTTPPrivacyArchiveHoldConfiguration selects one or both archive hold
// mutations on trusted HTTPS origins. Leave quota options empty to borrow an
// existing shared administrator limiter. The native hold owner remains the
// only authority and selecting these routes does not enable automatic erasure.
type HTTPPrivacyArchiveHoldConfiguration struct {
	Place, Release bool
	TrustedOrigins []identityhttp.Origin
	AdminNamespace string
	AdminKey       [32]byte
	Denied         func(context.Context, organizationhttp.AdminRateEvent) error
}

func (HTTPPrivacyArchiveHoldConfiguration) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("reference.HTTPPrivacyArchiveHoldConfiguration(redacted)"))
}

func (HTTPPrivacyArchiveHoldConfiguration) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (HTTPPrivacyArchiveHoldConfiguration) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

type privacyArchiveHoldHTTPState struct {
	place, release bool
	origins        []identityhttp.Origin
	cookie         string
	duration       time.Duration
	admin          *organizationhttp.AdminRateLimiter
	ownsAdmin      bool
}

func (h *privacyArchiveHoldHTTPState) close() {
	if h != nil && h.ownsAdmin {
		_ = h.admin.Close()
	}
}

func composePrivacyArchiveHoldHTTP(c StoreConfiguration, rate *httpRateState, candidates []*organizationhttp.AdminRateLimiter) (*privacyArchiveHoldHTTPState, error) {
	h := c.HTTPPrivacyArchiveHold
	if h == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_http_privacy_archive_hold"}
	if (!h.Place && !h.Release) || len(h.TrustedOrigins) == 0 || c.PrivacyArchiveHoldAdministration == nil ||
		c.PasswordSignin == nil || c.OTP == nil || c.HTTPRate == nil || rate == nil {
		return nil, invalid
	}
	cookie, err := c.PasswordSignin.Native.Issuance.Cookie.DeletionAttributes()
	if err != nil {
		return nil, invalid
	}
	admin, own, err := selectReferenceAdminRate(organizationhttp.AdminRateConfig{
		Shared: rate.backend, Namespace: h.AdminNamespace, Key: h.AdminKey,
		Denied: h.Denied, Now: time.Now, MaximumDuration: c.HTTPRate.MaximumDuration,
	}, candidates)
	if err != nil {
		return nil, invalid
	}
	return &privacyArchiveHoldHTTPState{place: h.Place, release: h.Release, origins: slices.Clone(h.TrustedOrigins),
		cookie: cookie.Name, duration: c.OTP.Coordinator.MaximumDuration, admin: admin, ownsAdmin: own}, nil
}

func (s *Server) privacyArchiveHoldOperations(network identityhttp.NetworkConfig) ([]identityhttp.OperationDescriptor, error) {
	h := s.state.features.archiveHoldHTTP
	if h == nil {
		return nil, nil
	}
	config := sessionhttp.PrivacyArchiveHoldConfig{
		Network: network, TrustedOrigins: h.origins, OriginalCookieName: h.cookie,
		Native: httpPrivacyArchiveHoldOwner{features: FeatureSet{state: s.state}}, Rate: h.admin, MaximumDuration: h.duration,
	}
	var operations []identityhttp.OperationDescriptor
	for _, candidate := range []struct {
		selected bool
		build    func(sessionhttp.PrivacyArchiveHoldConfig) (identityhttp.OperationDescriptor, error)
	}{
		{h.place, sessionhttp.NewPrivacyArchiveHoldPlaceOperation},
		{h.release, sessionhttp.NewPrivacyArchiveHoldReleaseOperation},
	} {
		if !candidate.selected {
			continue
		}
		operation, err := candidate.build(config)
		if err != nil {
			return nil, err
		}
		operations = append(operations, operation)
	}
	return operations, nil
}

type httpPrivacyArchiveHoldOwner struct{ features FeatureSet }

func (s httpPrivacyArchiveHoldOwner) ChangePrivacyArchiveHoldWithAdmission(ctx context.Context, input sessionhttp.PrivacyArchiveHoldInput, held bool, admit func(context.Context, identity.UserID) error) (sessionhttp.PrivacyArchiveHoldResult, error) {
	if admit == nil {
		return sessionhttp.PrivacyArchiveHoldResult{}, identity.InvalidInputError{Field: "privacy_archive_hold_admission"}
	}
	owner, err := s.features.PrivacyArchiveHoldAdministration()
	if err != nil {
		return sessionhttp.PrivacyArchiveHoldResult{}, err
	}
	result, err := owner.change(ctx, AdminPrivacyArchiveHoldRequest{
		TenantID: input.TenantID, UserID: input.UserID, Bearer: input.Bearer, CSRF: input.CSRF,
		Key: input.Key, ExpectedVersion: input.ExpectedVersion, Reason: input.Reason,
	}, held, admit)
	if err != nil {
		return sessionhttp.PrivacyArchiveHoldResult{}, err
	}
	operation := kernel.PrivacyArchiveHoldPlaceRegistration().Operation
	if !held {
		operation = kernel.PrivacyArchiveHoldReleaseRegistration().Operation
	}
	if result.Validate() != nil || result.Outcome != identity.CommitOutcomeCommitted || result.Feature == nil ||
		result.Feature.Operation != operation || result.Feature.BeforeVersion != input.ExpectedVersion ||
		result.Binding.TenantID != input.TenantID || result.Binding.UserID != input.UserID || result.AuditEventID == "" {
		return sessionhttp.PrivacyArchiveHoldResult{}, identity.UnavailableError{}
	}
	return sessionhttp.PrivacyArchiveHoldResult{CommandID: result.Binding.CommandID, HoldVersion: result.Feature.AfterVersion, AuditID: result.AuditEventID}, nil
}
