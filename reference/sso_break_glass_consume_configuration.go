package reference

import (
	"fmt"
	"maps"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// SSOBreakGlassConsumeConfiguration independently selects original recovery
// grant initiation, redemption and metadata-only reconciliation for one tenant,
// organization and trusted HTTPS origin. It enables no HTTP route, ordinary
// session or enforcement mutation. Authorization must explicitly authorize the
// service actor's scoped preauth issuance and original consumption queries.
// RecoveryIssuer uses the dedicated identity.sso.break-glass audience and the
// original issuance key history. Browser and recovery keys must be dedicated,
// independent of ordinary session keys and each other; retain original browser
// versions while their flows may remain live. Dependencies are borrowed and
// must support concurrent bounded calls for the graph's lifetime.
type SSOBreakGlassConsumeConfiguration struct {
	TenantID                identity.TenantID
	OrganizationID          string
	Origin                  string
	ActorID                 identity.ActorID
	PolicyID                string
	Authorization           authorization.Service
	RecoveryIssuer          capabilitypg.IssuerConfig
	BrowserLookupKeys       map[uint32]session.DigestKey
	BrowserLookupKeyVersion uint32
	RecoveryLookupKey       session.DigestKey
	RecoveryCSRFKey         session.CSRFKey
}

func (SSOBreakGlassConsumeConfiguration) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.SSOBreakGlassConsumeConfiguration(redacted)"))
}

func (SSOBreakGlassConsumeConfiguration) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

func (SSOBreakGlassConsumeConfiguration) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

type ssoBreakGlassConsumeState struct {
	scope   SSOBreakGlassConsumeConfiguration
	service *ssopg.BreakGlassConsumeService
}

func validateSSOBreakGlassConsumeSelection(c StoreConfiguration) error {
	n := c.SSOBreakGlassConsume
	if n == nil {
		return nil
	}
	invalid := identity.InvalidInputError{Field: "reference_sso_break_glass_consume"}
	if c.Session == nil || c.OTP == nil || c.PasswordSignin == nil ||
		!validDirectorySelector(string(n.TenantID)) || !validDirectorySelector(n.OrganizationID) ||
		!validDirectorySelector(string(n.ActorID)) || !validDirectorySelector(n.PolicyID) ||
		!validReferenceSAMLProviderOrigin(identityhttp.Origin(n.Origin)) || nilServerDependency(n.Authorization) ||
		n.RecoveryIssuer.Audience != "identity.sso.break-glass" ||
		len(n.BrowserLookupKeys) < 1 || len(n.BrowserLookupKeys) > 4 || n.BrowserLookupKeyVersion == 0 ||
		n.BrowserLookupKeys[n.BrowserLookupKeyVersion] == (session.DigestKey{}) ||
		n.RecoveryLookupKey == (session.DigestKey{}) || n.RecoveryCSRFKey.Version() == 0 {
		return invalid
	}
	for version, key := range n.BrowserLookupKeys {
		probe, _ := session.ParseToken("AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE")
		digest, err := probe.Digest(key, "reference-key-profile")
		if err != nil || version != digest.KeyVersion || referenceSSOBreakGlassKeyUsedBySession(key, []session.DigestKey{n.RecoveryLookupKey}) {
			return invalid
		}
		if referenceSSOBreakGlassKeyUsedBySession(key, c.Session.Native.Validation.LookupKeys) {
			return invalid
		}
	}
	if referenceSSOBreakGlassKeyUsedBySession(n.RecoveryLookupKey, c.Session.Native.Validation.LookupKeys) {
		return invalid
	}
	csrf, _ := session.ParseCSRFToken("AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE")
	binding := session.CSRFBinding{TenantID: "reference-key-profile", SessionID: "reference-key-profile", SessionVersion: 1}
	csrfState, err := csrf.Digest(n.RecoveryCSRFKey, binding)
	if err != nil {
		return invalid
	}
	for _, key := range c.Session.CSRFKeys {
		if csrfState.Check(binding, csrf, key) == nil {
			return invalid
		}
	}
	policy, selected := referenceNativeRequiredSSOPolicy(c.PasswordSignin)
	if !selected || policy == nil {
		return invalid
	}
	return validateRequiredSSOSelection(c)
}

func referenceSSOBreakGlassKeyUsedBySession(key session.DigestKey, ordinary []session.DigestKey) bool {
	profile := SessionConfiguration{}
	profile.Native.Validation.LookupKeys = ordinary
	return sessionKeysMatch(profile, key, session.CSRFKey{})
}

func composeSSOBreakGlassConsume(c StoreConfiguration, d ReferenceDependencies) (*ssoBreakGlassConsumeState, error) {
	if err := validateSSOBreakGlassConsumeSelection(c); err != nil {
		return nil, err
	}
	if c.SSOBreakGlassConsume == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_sso_break_glass_consume"}
	if d.PostgreSQL == nil {
		return nil, invalid
	}
	scope := *c.SSOBreakGlassConsume
	scope.BrowserLookupKeys = maps.Clone(scope.BrowserLookupKeys)
	execution := c.Session.Native.Execution
	query := c.OTP.RequestKeys.Policy
	query.Authorization, query.Clock, query.PolicyVersion = scope.Authorization, execution.Clock, execution.PolicyVersion
	coordinator := c.OTP.Coordinator
	coordinator.RetainedFingerprintKeys = maps.Clone(coordinator.RetainedFingerprintKeys)
	// This owner produces recovery-only sessions; ordinary final-authentication
	// and request-key admission authority are not inherited from the OTP graph.
	coordinator.QueryPolicy, coordinator.AdmissionPolicy, coordinator.FinalAuthentication = &query, nil, nil
	issuer, err := capabilitypg.NewIssuer(scope.RecoveryIssuer)
	if err != nil {
		return nil, invalid
	}
	service, err := ssopg.NewBreakGlassConsumeService(d.PostgreSQL, ssopg.BreakGlassConsumeConfig{
		Repository: execution.Repository, Coordinator: coordinator, Issuer: issuer,
		BrowserAuthorization: scope.Authorization, BrowserLookupKeys: scope.BrowserLookupKeys, BrowserLookupKeyVersion: scope.BrowserLookupKeyVersion,
		RecoveryLookupKey: scope.RecoveryLookupKey, RecoveryCSRFKey: scope.RecoveryCSRFKey,
		Origin: scope.Origin, ActorID: scope.ActorID, PolicyID: scope.PolicyID, PolicyVersion: execution.PolicyVersion,
		MaximumDuration: min(5*time.Second, c.Session.Native.MaximumDuration, c.OTP.Timeout),
	})
	if err != nil {
		return nil, err
	}
	return &ssoBreakGlassConsumeState{scope: scope, service: service}, nil
}
