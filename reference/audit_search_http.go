package reference

import (
	"context"
	"fmt"

	identity "github.com/faustbrian/go-identity"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

// HTTPAuditSearchConfiguration selects the original-cookie indexed search
// route. Leave all quota fields empty when another selected feature owns the
// shared administrative limiter.
type HTTPAuditSearchConfiguration struct {
	// AdminNamespace names the shared quota when Search owns it.
	AdminNamespace string
	// AdminKey separates private quota keys when Search owns the limiter.
	AdminKey [32]byte
	// Denied audits administrative quota denial when Search owns the limiter.
	Denied func(context.Context, organizationhttp.AdminRateEvent) error
}

// Format omits the private quota configuration.
func (HTTPAuditSearchConfiguration) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("reference.HTTPAuditSearchConfiguration(redacted)"))
}

// MarshalJSON denies serialization of the quota key.
func (HTTPAuditSearchConfiguration) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// MarshalText denies text serialization of the quota key.
func (HTTPAuditSearchConfiguration) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func composeAuditSearchHTTP(c StoreConfiguration, rate *httpRateState, candidates []*organizationhttp.AdminRateLimiter) (*auditReadHTTPState, error) {
	h := c.HTTPAuditSearch
	if h == nil {
		return nil, nil
	}
	return composeAuditReadHTTP(c, rate, candidates, organizationhttp.AdminRateConfig{
		Namespace: h.AdminNamespace, Key: h.AdminKey, Denied: h.Denied,
	}, "reference_http_audit_search")
}

type httpAuditSearchOwner struct{ features FeatureSet }

func (s httpAuditSearchOwner) AuditSearchWithAdmission(ctx context.Context, input sessionhttp.AuditSearchInput, admit func(context.Context, identity.UserID) error) (sessionhttp.AuditSearchResult, error) {
	if admit == nil {
		return sessionhttp.AuditSearchResult{}, identity.InvalidInputError{Field: "audit_search_admission"}
	}
	investigator, err := openAuditHTTPInvestigator(s.features, input.Bearer.Token())
	if err != nil {
		return sessionhttp.AuditSearchResult{}, err
	}
	actors := make([]identity.ActorID, len(input.ActorIDs))
	for i, value := range input.ActorIDs {
		actors[i] = identity.ActorID(value)
	}
	subjects := make([]identity.UserID, len(input.SubjectIDs))
	for i, value := range input.SubjectIDs {
		subjects[i] = identity.UserID(value)
	}
	fields := make([]AuditFieldName, len(input.Fields))
	for i, value := range input.Fields {
		fields[i] = AuditFieldName(value)
	}
	page, err := investigator.auditSearch(ctx, AuditSearchRequest{
		TenantID: input.TenantID, From: input.From, To: input.To, Limit: input.Limit, Cursor: input.Cursor,
		Predicates: AuditIndexedPredicates{EventTypes: input.EventTypes, ActorIDs: actors, SubjectIDs: subjects, ResourceIDs: input.ResourceIDs},
		Projection: AuditProjectionSpec{Fields: fields},
	}, admit)
	if err != nil {
		return sessionhttp.AuditSearchResult{}, err
	}
	out := sessionhttp.AuditSearchResult{
		Records: make([]sessionhttp.AuditGetRecord, 0, len(page.Records)), NextCursor: page.NextCursor, QueryDigest: page.QueryDigest,
		InvestigationID: page.InvestigationID,
	}
	for _, record := range page.Records {
		out.Records = append(out.Records, auditHTTPRecord(record))
	}
	return out, nil
}
