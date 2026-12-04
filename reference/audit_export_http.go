package reference

import (
	"context"
	"fmt"
	"slices"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

// HTTPAuditExportConfiguration selects the original-cookie HTTPS download.
// Supply trusted exact origins. Leave quota options empty when another
// selected administrative feature owns the shared limiter.
type HTTPAuditExportConfiguration struct {
	TrustedOrigins []identityhttp.Origin
	AdminNamespace string
	AdminKey       [32]byte
	Denied         func(context.Context, organizationhttp.AdminRateEvent) error
}

// Format omits the private quota configuration.
func (HTTPAuditExportConfiguration) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("reference.HTTPAuditExportConfiguration(redacted)"))
}

// MarshalJSON denies serialization of the quota key.
func (HTTPAuditExportConfiguration) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// MarshalText denies text serialization of the quota key.
func (HTTPAuditExportConfiguration) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

type auditExportHTTPState struct {
	*auditReadHTTPState
	origins []identityhttp.Origin
}

func (h *auditExportHTTPState) close() {
	if h != nil {
		h.auditReadHTTPState.close()
	}
}

func composeAuditExportHTTP(c StoreConfiguration, rate *httpRateState, candidates []*organizationhttp.AdminRateLimiter) (*auditExportHTTPState, error) {
	h := c.HTTPAuditExport
	if h == nil {
		return nil, nil
	}
	if len(h.TrustedOrigins) == 0 {
		return nil, identity.InvalidInputError{Field: "reference_http_audit_export"}
	}
	shared, err := composeAuditReadHTTP(c, rate, candidates, organizationhttp.AdminRateConfig{
		Namespace: h.AdminNamespace, Key: h.AdminKey, Denied: h.Denied,
	}, "reference_http_audit_export")
	if err != nil {
		return nil, err
	}
	return &auditExportHTTPState{auditReadHTTPState: shared, origins: slices.Clone(h.TrustedOrigins)}, nil
}

type httpAuditExportOwner struct{ features FeatureSet }

func (s httpAuditExportOwner) AuditExportWithAdmission(ctx context.Context, input sessionhttp.AuditExportInput, admit func(context.Context, identity.UserID) error) (sessionhttp.AuditExportResult, error) {
	if admit == nil {
		return sessionhttp.AuditExportResult{}, identity.InvalidInputError{Field: "audit_export_admission"}
	}
	owner, err := openAuditHTTPInvestigator(s.features, input.Bearer.Token())
	if err != nil {
		return sessionhttp.AuditExportResult{}, err
	}
	result, err := owner.auditExport(ctx, AuditExportRequest{TenantID: input.TenantID, InvestigationID: input.InvestigationID, QueryDigest: input.QueryDigest,
		Format: AuditExportFormat(input.Format), MaximumRecords: input.MaximumRecords, MaximumBytes: input.MaximumBytes, Reason: input.Reason,
		Cursor: input.Cursor, IdempotencyKey: input.Key, CSRF: input.CSRF}, admit)
	if err != nil {
		return sessionhttp.AuditExportResult{}, err
	}
	return sessionhttp.AuditExportResult{Stream: result.Stream, ContentLength: result.ContentLength, ContentDigest: result.ContentDigest,
		ContinuationCursor: result.ContinuationCursor, AuditID: result.AuditID}, nil
}
