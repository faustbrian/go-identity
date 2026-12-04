package reference

import (
	"context"
	"fmt"

	identity "github.com/faustbrian/go-identity"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

// HTTPAuditListConfiguration selects the original-cookie chronological read.
// Leave quota options empty when another selected feature owns the limiter.
type HTTPAuditListConfiguration struct {
	AdminNamespace string
	AdminKey       [32]byte
	Denied         func(context.Context, organizationhttp.AdminRateEvent) error
}

func (HTTPAuditListConfiguration) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("reference.HTTPAuditListConfiguration(redacted)"))
}

func (HTTPAuditListConfiguration) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (HTTPAuditListConfiguration) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func composeAuditListHTTP(c StoreConfiguration, rate *httpRateState, candidates []*organizationhttp.AdminRateLimiter) (*auditReadHTTPState, error) {
	h := c.HTTPAuditList
	if h == nil {
		return nil, nil
	}
	return composeAuditReadHTTP(c, rate, candidates, organizationhttp.AdminRateConfig{
		Namespace: h.AdminNamespace, Key: h.AdminKey, Denied: h.Denied,
	}, "reference_http_audit_list")
}

type httpAuditListOwner struct{ features FeatureSet }

func (s httpAuditListOwner) AuditListWithAdmission(ctx context.Context, input sessionhttp.AuditListInput, admit func(context.Context, identity.UserID) error) (sessionhttp.AuditListResult, error) {
	if admit == nil {
		return sessionhttp.AuditListResult{}, identity.InvalidInputError{Field: "audit_list_admission"}
	}
	token, err := session.ParseToken(input.Bearer.Token())
	if err != nil {
		return sessionhttp.AuditListResult{}, session.ErrUnauthenticated
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		return sessionhttp.AuditListResult{}, session.ErrUnauthenticated
	}
	investigator, err := s.features.AuditInvestigation(credential)
	if err != nil {
		return sessionhttp.AuditListResult{}, err
	}
	page, err := investigator.auditList(ctx, AuditListRequest{
		TenantID: input.TenantID, From: input.From, To: input.To, Limit: input.Limit, Cursor: input.Cursor,
	}, admit)
	if err != nil {
		return sessionhttp.AuditListResult{}, err
	}
	out := sessionhttp.AuditListResult{Records: make([]sessionhttp.AuditGetRecord, 0, len(page.Records)), NextCursor: page.NextCursor}
	for _, record := range page.Records {
		out.Records = append(out.Records, auditHTTPRecord(record))
	}
	return out, nil
}
