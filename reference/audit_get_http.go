package reference

import (
	"context"
	"fmt"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

// HTTPAuditGetConfiguration selects the original-cookie point read. Leave all
// quota options empty when another selected feature owns the shared limiter.
type HTTPAuditGetConfiguration struct {
	AdminNamespace string
	AdminKey       [32]byte
	Denied         func(context.Context, organizationhttp.AdminRateEvent) error
}

func (HTTPAuditGetConfiguration) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("reference.HTTPAuditGetConfiguration(redacted)"))
}

func (HTTPAuditGetConfiguration) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (HTTPAuditGetConfiguration) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

type auditReadHTTPState struct {
	cookie    string
	duration  time.Duration
	admin     *organizationhttp.AdminRateLimiter
	ownsAdmin bool
}

func (h *auditReadHTTPState) close() {
	if h != nil && h.ownsAdmin {
		_ = h.admin.Close()
	}
}

func composeAuditGetHTTP(c StoreConfiguration, rate *httpRateState, candidates []*organizationhttp.AdminRateLimiter) (*auditReadHTTPState, error) {
	h := c.HTTPAuditGet
	if h == nil {
		return nil, nil
	}
	return composeAuditReadHTTP(c, rate, candidates, organizationhttp.AdminRateConfig{
		Namespace: h.AdminNamespace, Key: h.AdminKey, Denied: h.Denied,
	}, "reference_http_audit_get")
}

func composeAuditReadHTTP(c StoreConfiguration, rate *httpRateState, candidates []*organizationhttp.AdminRateLimiter, config organizationhttp.AdminRateConfig, field string) (*auditReadHTTPState, error) {
	invalid := identity.InvalidInputError{Field: field}
	if rate == nil {
		return nil, invalid
	}
	cookie, err := c.Session.Native.Cookie.DeletionAttributes()
	if err != nil {
		return nil, invalid
	}
	config.Shared, config.Now, config.MaximumDuration = rate.backend, time.Now, c.HTTPRate.MaximumDuration
	admin, own, err := selectReferenceAdminRate(config, candidates)
	if err != nil {
		return nil, invalid
	}
	return &auditReadHTTPState{cookie: cookie.Name, duration: c.AuditInvestigation.MaximumDuration, admin: admin, ownsAdmin: own}, nil
}

func (s *Server) auditHTTPFeature(network identityhttp.NetworkConfig) (*identityhttp.Feature, error) {
	var ops []identityhttp.OperationDescriptor
	if h := s.state.features.auditGetHTTP; h != nil {
		op, err := sessionhttp.NewAuditGetOperation(sessionhttp.AuditGetConfig{
			Network: network, OriginalCookieName: h.cookie, Native: httpAuditGetOwner{features: FeatureSet{state: s.state}},
			Rate: h.admin, MaximumDuration: h.duration,
		})
		if err != nil {
			return nil, err
		}
		ops = append(ops, op)
	}
	if h := s.state.features.auditListHTTP; h != nil {
		op, err := sessionhttp.NewAuditListOperation(sessionhttp.AuditListConfig{
			Network: network, OriginalCookieName: h.cookie, Native: httpAuditListOwner{features: FeatureSet{state: s.state}},
			Rate: h.admin, MaximumDuration: h.duration,
		})
		if err != nil {
			return nil, err
		}
		ops = append(ops, op)
	}
	if h := s.state.features.auditSearchHTTP; h != nil {
		op, err := sessionhttp.NewAuditSearchOperation(sessionhttp.AuditSearchConfig{
			Network: network, OriginalCookieName: h.cookie, Native: httpAuditSearchOwner{features: FeatureSet{state: s.state}},
			Rate: h.admin, MaximumDuration: h.duration,
		})
		if err != nil {
			return nil, err
		}
		ops = append(ops, op)
	}
	if h := s.state.features.auditExportHTTP; h != nil {
		op, err := sessionhttp.NewAuditExportOperation(sessionhttp.AuditExportConfig{
			Network: network, TrustedOrigins: h.origins, OriginalCookieName: h.cookie,
			Native: httpAuditExportOwner{features: FeatureSet{state: s.state}}, Rate: h.admin, MaximumDuration: h.duration,
		})
		if err != nil {
			return nil, err
		}
		ops = append(ops, op)
	}
	if update := s.state.features.auditPolicyHTTP; update != nil {
		op, err := s.auditRetentionPolicyUpdateOperation(update, network)
		if err != nil {
			return nil, err
		}
		ops = append(ops, op)
	}
	if hold := s.state.features.auditLegalHoldHTTP; hold != nil {
		holdOps, err := s.auditLegalHoldOperations(hold, network)
		if err != nil {
			return nil, err
		}
		ops = append(ops, holdOps...)
	}
	holds, err := s.privacyArchiveHoldOperations(network)
	if err != nil {
		return nil, err
	}
	ops = append(ops, holds...)
	// The platform catalog routes are identity/reference operations too.
	platform, err := s.platformAuthorityOperations(network)
	if err != nil {
		return nil, err
	}
	ops = append(ops, platform...)
	if len(ops) == 0 {
		return nil, nil
	}
	feature, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/reference", Operations: ops})
	if err != nil {
		return nil, err
	}
	return &feature, nil
}

type httpAuditGetOwner struct{ features FeatureSet }

func (s httpAuditGetOwner) AuditGetWithAdmission(ctx context.Context, input sessionhttp.AuditGetInput, admit func(context.Context, identity.UserID) error) (sessionhttp.AuditGetResult, error) {
	if admit == nil {
		return sessionhttp.AuditGetResult{}, identity.InvalidInputError{Field: "audit_get_admission"}
	}
	reader, err := openAuditHTTPInvestigator(s.features, input.Bearer.Token())
	if err != nil {
		return sessionhttp.AuditGetResult{}, err
	}
	result, err := reader.auditGet(ctx, AuditGetRequest{TenantID: input.TenantID, RecordID: input.RecordID}, admit)
	if err != nil {
		return sessionhttp.AuditGetResult{}, err
	}
	return sessionhttp.AuditGetResult{Record: auditHTTPRecord(result.Record)}, nil
}

func openAuditHTTPInvestigator(features FeatureSet, bearer string) (AuditInvestigator, error) {
	token, err := session.ParseToken(bearer)
	if err != nil {
		return AuditInvestigator{}, session.ErrUnauthenticated
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		return AuditInvestigator{}, session.ErrUnauthenticated
	}
	return features.AuditInvestigation(credential)
}

func auditHTTPRecord(record AuditProjection) sessionhttp.AuditGetRecord {
	fields := make([]sessionhttp.AuditGetField, 0, len(record.Fields))
	for _, field := range record.Fields {
		fields = append(fields, sessionhttp.AuditGetField{Name: string(field.Name), Value: field.Value.String, Redacted: field.Redacted})
	}
	return sessionhttp.AuditGetRecord{
		RecordID: record.RecordID, TenantID: record.TenantID, EventType: record.EventType, OccurredAt: record.OccurredAt, Fields: fields,
	}
}
