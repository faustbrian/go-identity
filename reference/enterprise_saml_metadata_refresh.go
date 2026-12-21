package reference

import (
	"context"
	"fmt"
	"io"
	"math"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// EnterpriseSAMLMetadataRefresh selects one deployment-approved active metadata
// refresh through the existing organization-bound native credential owner. It
// retains an immutable current configuration; it never mutates a running graph.
// Keep nested configuration references immutable while this toolkit is in use.
type EnterpriseSAMLMetadataRefresh struct {
	current EnterpriseSAMLConfiguration
	owner   *ssopg.ProviderCredentialsService
}

// NewEnterpriseSAMLMetadataRefresh binds the existing concrete native owner to
// independently approved metadata for the exact current selected provider. The
// approval must come from deployment configuration, never request-derived data.
// The original owner and ordinary disabled-provider rotations remain unchanged.
func NewEnterpriseSAMLMetadataRefresh(current EnterpriseSAMLConfiguration, owner *ssopg.ProviderCredentialsService, approval ssopg.SAMLMetadataRefreshApproval) (*EnterpriseSAMLMetadataRefresh, error) {
	p := current.Profile
	if owner == nil || current.Login.TenantID == "" || p.ProviderID == "" || p.OrganizationID == "" || p.ProviderVersion == 0 || p.ProviderVersion == math.MaxUint64 || current.Login.Origin == "" || p.TrustedOrigin != current.Login.Origin || approval.ProviderID != string(p.ProviderID) || approval.ProviderVersion != p.ProviderVersion {
		return nil, sso.ErrInvalidInput
	}
	selected, err := owner.WithSAMLMetadataRefresh(approval)
	if err != nil {
		return nil, err
	}
	return &EnterpriseSAMLMetadataRefresh{current: current, owner: selected}, nil
}

// Refresh calls the native transaction/recovery owner with the original request.
// Only its committed or recovered completion returns a successor configuration;
// every denial, in-progress or unknown outcome returns nil. Preserve the native
// result and error for recovery; unknown is never permission to create a new key.
// A successful return is a historical installation receipt, not a current-state
// lease. Recompose through ComposeStores and publish the completed graph only
// after this succeeds. Existing SP/IdP/logout references are retained unchanged.
// Native refresh refuses live predecessor sign-in custody; finish it and retry
// the same request only when the native owner reports its known busy refusal.
func (s *EnterpriseSAMLMetadataRefresh) Refresh(ctx context.Context, request ssopg.ProviderSAMLMetadataRefreshRequest) (*EnterpriseSAMLConfiguration, sso.ProviderCredentialsRotateResult, error) {
	if s == nil || s.owner == nil || ctx == nil {
		return nil, sso.ProviderCredentialsRotateResult{}, sso.ErrInvalidInput
	}
	p := s.current.Profile
	binding := request.MetadataReference.Context()
	if request.ProviderID != string(p.ProviderID) || request.ExpectedVersion != p.ProviderVersion || binding.TenantID != string(s.current.Login.TenantID) || binding.OrganizationID != string(p.OrganizationID) {
		return nil, sso.ProviderCredentialsRotateResult{}, sso.ErrForbidden
	}
	out, err := s.owner.ProviderSAMLMetadataRefresh(ctx, request)
	if err != nil {
		return nil, out, err
	}
	next, err := enterpriseSAMLMetadataRefreshSuccessor(s.current, out)
	return next, out, err
}

func enterpriseSAMLMetadataRefreshSuccessor(current EnterpriseSAMLConfiguration, out sso.ProviderCredentialsRotateResult) (*EnterpriseSAMLConfiguration, error) {
	version := current.Profile.ProviderVersion
	if version == 0 || version == math.MaxUint64 || out.Completion.Outcome != identity.CommitOutcomeCommitted || out.ReconciliationRequired || !out.Active || out.ProviderID != string(current.Profile.ProviderID) || out.Version != version+1 || out.Completion.Feature == nil || out.Completion.Feature.BeforeVersion != version || out.Completion.Feature.AfterVersion != out.Version {
		return nil, sso.ErrUnavailable
	}
	next := current
	next.Profile.ProviderVersion = out.Version
	return &next, nil
}

func (EnterpriseSAMLMetadataRefresh) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "reference.EnterpriseSAMLMetadataRefresh(redacted)")
}
func (EnterpriseSAMLMetadataRefresh) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (EnterpriseSAMLMetadataRefresh) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
