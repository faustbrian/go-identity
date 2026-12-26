package reference

import (
	"context"
	"crypto/ecdsa"
	"fmt"
	"slices"
	"time"

	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	oauth "github.com/faustbrian/go-oauth-server"
	"github.com/faustbrian/go-oauth-server/device"
	oauthpg "github.com/faustbrian/go-oauth-server/postgres"
	devicepg "github.com/faustbrian/go-oauth-server/postgres/device"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

// OAuthDeviceConfiguration selects a configured public or Basic device client
// profile over the selected primary password-session and durable admission
// graph. Supply the native bounded policies and retained keyrings; the shared
// risk graph is the sole owner of command-counter digest keys. Supply the
// native policy for the selected protected OAuth actions.
// Managed clients, workload/OIDC profiles and separate session or store owners
// are not selected. Construction performs no IO, and copies its inputs.
// Installing this native history does not select any HTTP route by itself.
type OAuthDeviceConfiguration struct {
	Protocol              oauth.Config
	Schema                string
	TokenKeys             []oauth.TokenDigestKey
	ActiveTokenKeyVersion uint32
	IntentKey             [32]byte
	ActiveEnvelopeKeyID   string
	Coordinator           kernel.CoordinatorConfig
	RequestKeys           kernel.RequestKeyConfig
	PolicyID              string
	Counters              riskpg.Config
	Device                devicepg.Config
	// SubjectBoundSessions opts trusted in-process callers into pending issuance
	// from an original current password session. It selects no HTTP route,
	// approval or consent; the registered device client must still authenticate.
	SubjectBoundSessions bool
	// ConsentBoundSessions independently selects pending issuance bound to an
	// existing exact native consent and the genuine original session subject.
	// Missing consent denies; no HTTP route or silent approval is selected.
	ConsentBoundSessions bool
	// AccessSubjectKey keys the opaque external sub of this issuer's users (JWT
	// access and introspection), so no response carries a raw user ID. It is
	// required when the issuer uses JWT access or owning-client introspection,
	// is never rotated (a new key re-identifies every user to every client),
	// and is dedicated: never a digest, intent, envelope or signing key.
	AccessSubjectKey [32]byte
	// AccessSigning is the ES256 authority for RFC 9068 JWT access. It is
	// required exactly when Protocol.AccessFormat is JWT, which also requires
	// the HTTP routes; the same authority signs every access token and backs
	// the issuer's only JWKS route.
	AccessSigning *oauth.SigningAuthority
}

// HTTPOAuthDeviceConfiguration enables the device authorization and consent
// operations and the device grant on the canonical token endpoint. The issuer
// host must resolve to the device policy's exact tenant, and a shared strict
// HTTP rate store must be selected. No verification UI is included.
type HTTPOAuthDeviceConfiguration struct {
	Namespace string
	// EmergencyMaximumKeys and Degraded configure the rate.safe owner of the
	// JWKS route, which JWT access mounts on the issuer. Both are required
	// exactly when the device issuer uses JWT access.
	EmergencyMaximumKeys int
	Degraded             func(context.Context, identityhttp.SafeRateEvent) error
}

type oauthDeviceState struct {
	core                 *oauth.Service
	native               *device.Service
	directory            *kernel.Repository
	scope                kernel.DirectoryAuthorityQuery
	cookie               session.CookiePolicy
	crypto               *envelope.Service
	keyRef               string
	schema               string
	issuer               string
	maximum              time.Duration
	transport            *HTTPOAuthDeviceConfiguration
	rateBudget           time.Duration
	subjectBoundSessions bool
	consentBoundSessions bool
	// accessSigning is the store-bound signing service of JWT access, nil for
	// opaque access; the JWKS route serves exactly its published keys.
	accessSigning *oauth.SigningService
	// accessCustody guards readiness of JWT access; nil for opaque access.
	accessCustody *accessSigningCustody
}

func (s *storeState) composeOAuthDevice(c StoreConfiguration, d ReferenceDependencies, sessions *sessionState) (*oauthDeviceState, error) {
	if c.OAuthDevice == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_oauth_device"}
	p := c.OAuthDevice
	keys, ok := d.EnvelopeKeys.(*keyring.Provider)
	if !ok || keys == nil || sessions == nil || c.PasswordSignin.MFA != nil || len(c.Session.CSRFKeys) == 0 {
		return nil, identity.InvalidInputError{Field: "reference_oauth_device_password_profile"}
	}
	if d.PostgreSQL.Raw().Config().ConnConfig.RuntimeParams["search_path"] != "public" {
		return nil, invalid
	}
	if _, err := sessions.config.Cookie.DeletionAttributes(); err != nil {
		return nil, invalid
	}
	if !slices.Contains(c.OTP.BootstrapTenantIDs, p.Device.Policy.TenantID) || s.tenants[string(p.Device.Policy.TenantID)] == nil {
		return nil, identity.InvalidInputError{Field: "reference_oauth_device_tenant"}
	}
	if p.Schema == "public" || p.Schema == "audit" || p.Schema == "identity" || p.Schema == "identity_password" ||
		p.Schema == s.config.Schema || p.Schema == c.Session.Native.Execution.Repository.Schema ||
		p.Schema == c.OTP.Store.Schema || p.Schema == c.OTP.Store.PreAuth.Schema {
		return nil, invalid
	}
	protocol, err := p.Protocol.Validated()
	if err != nil || !validReferenceDeviceProtocol(protocol, p.Device.Policy, c.OTP.Timeout) {
		return nil, identity.InvalidInputError{Field: "reference_oauth_device_protocol"}
	}
	if !sameReferenceOAuthAdmission(p.Coordinator, p.RequestKeys, c.OTP.RequestKeys.Policy) {
		return nil, identity.InvalidInputError{Field: "reference_oauth_device_admission"}
	}
	counters := p.Counters
	if counters.Schema != s.config.Schema || counters.PolicyVersion != p.RequestKeys.Policy.PolicyVersion || !counters.EnforceLockouts ||
		counters.LockoutMutations != nil || counters.RetainCounterKeyVersions || counters.UseIssuer != nil || counters.UseCounters != nil || len(counters.CaptchaCustody) != 0 {
		return nil, identity.InvalidInputError{Field: "reference_oauth_device_counters"}
	}
	if counters.CommandCounters == nil {
		return nil, identity.InvalidInputError{Field: "reference_oauth_device_counters"}
	}
	// The deployed graph supplies the one shared scope for protected limits.
	// A caller cannot provide a second digest identity for the same actions.
	counters.CommandCounters = &risk.CommandCounterPolicyConfig{Policy: counters.CommandCounters.Policy, Keys: s.keys}

	selected := c.Session.Native
	if _, ok := selected.Execution.Clock.(clock.System); !ok {
		return nil, invalid
	}
	selected.Validation.Clock = selected.Execution.Clock
	profile := sessionpg.SessionServiceConfig{Repository: selected.Execution.Repository,
		Profile: sessionpg.IdentifierAdmissionConfig(selected.Execution.Profile), Validation: selected.Validation}
	// JWT access needs the HTTP routes, which mount its only JWKS route, and a
	// signing authority that can sign for the whole access lifetime.
	jwt := protocol.AccessFormat == oauth.AccessFormatJWT
	if jwt != (p.AccessSigning != nil) || jwt && (c.HTTPOAuthDevice == nil || p.AccessSigning.MaximumTTL() < protocol.AccessTTL ||
		c.HTTPOAuthDevice.Degraded == nil || c.HTTPOAuthDevice.EmergencyMaximumKeys <= 0) ||
		!jwt && c.HTTPOAuthDevice != nil && (c.HTTPOAuthDevice.Degraded != nil || c.HTTPOAuthDevice.EmergencyMaximumKeys != 0) {
		return nil, identity.InvalidInputError{Field: "reference_oauth_device_access_signing"}
	}
	// One signing lifecycle per schema: another JWT access issuer in the same
	// schema would share its signing tables and selection.
	if jwt && (c.OAuthWorkload != nil && c.OAuthWorkload.Schema == p.Schema || c.OAuthConfidentialOIDC != nil && c.OAuthConfidentialOIDC.Schema == p.Schema) {
		return nil, identity.InvalidInputError{Field: "reference_oauth_device_access_signing"}
	}
	storeConfig := oauthpg.Config{
		Schema: p.Schema, Protocol: protocol, Session: profile, CSRFKeys: c.Session.CSRFKeys,
		TokenKeys: p.TokenKeys, ActiveTokenKeyVersion: p.ActiveTokenKeyVersion,
		IntentKey: p.IntentKey, ActiveEnvelopeKeyID: p.ActiveEnvelopeKeyID,
		Coordinator: p.Coordinator, RequestKeys: p.RequestKeys, PolicyID: p.PolicyID,
		Counters: counters, ConsentManagement: true, AccessSigning: p.AccessSigning,
		AccessSubjectKey: p.AccessSubjectKey, AccessSubjectSource: keyedAccessSubject(p.AccessSubjectKey, p.IntentKey, p.TokenKeys),
	}
	store, err := oauthpg.NewStore(d.PostgreSQL, storeConfig, keys)
	if err != nil {
		return nil, identity.InvalidInputError{Field: "reference_oauth_device_store"}
	}
	var accessSigning *oauth.SigningService
	var accessCustody *accessSigningCustody
	if jwt {
		// The JWKS route's signing service binds the same authority to the same
		// store lifecycle the issuer signs through, never a second authority.
		if accessSigning, err = oauth.NewSigningService(p.AccessSigning, store); err != nil {
			return nil, identity.InvalidInputError{Field: "reference_oauth_device_access_signing"}
		}
		accessCustody = newAccessSigningCustody(d.PostgreSQL, p.Schema, p.AccessSigning)
	}
	// Use the same primary profile as sign-out; never pass the general-purpose
	// multi-profile reader or its optional positive cache to device review.
	primarySessions, err := sessionpg.NewSessionService(d.PostgreSQL, profile)
	if err != nil {
		return nil, identity.InvalidInputError{Field: "reference_oauth_device_password_profile"}
	}
	core, err := oauth.NewService(protocol, oauth.Dependencies{Store: store, Sessions: primarySessions})
	if err != nil {
		return nil, identity.InvalidInputError{Field: "reference_oauth_device_protocol"}
	}
	native, err := devicepg.NewStore(store, p.Device)
	if err != nil {
		return nil, identity.InvalidInputError{Field: "reference_oauth_device_policy"}
	}
	service, err := device.NewService(core, p.Device.Policy, native)
	if err != nil {
		return nil, invalid
	}
	directory, err := kernel.NewRepository(d.PostgreSQL, kernel.Config{MaximumDuration: protocol.MaximumDuration})
	if err != nil {
		return nil, invalid
	}
	crypto, err := envelope.NewService(keys)
	if err != nil {
		return nil, invalid
	}
	state := &oauthDeviceState{core: core, native: service, directory: directory, cookie: selected.Cookie, crypto: crypto,
		scope:  kernel.DirectoryAuthorityQuery{GlobalAuthorityID: profile.Profile.GlobalAuthorityID, TenantID: p.Device.Policy.TenantID},
		keyRef: p.ActiveEnvelopeKeyID, schema: p.Schema, issuer: protocol.Issuer.String(), maximum: protocol.MaximumDuration,
		subjectBoundSessions: p.SubjectBoundSessions, consentBoundSessions: p.ConsentBoundSessions,
		accessSigning: accessSigning, accessCustody: accessCustody}
	if c.HTTPOAuthDevice != nil {
		if s.httpRate == nil || c.HTTPRate == nil || c.HTTPOAuthDevice.Namespace == "" || !protocol.Discovery.Enabled {
			return nil, identity.InvalidInputError{Field: "reference_http_oauth_device"}
		}
		transport := *c.HTTPOAuthDevice
		state.transport, state.rateBudget = &transport, c.HTTPRate.MaximumDuration
	}
	return state, nil
}

func validReferenceDeviceProtocol(p oauth.Config, policy oauth.DevicePolicy, graphBudget time.Duration) bool {
	if _, ok := p.Clock.(clock.System); !ok || p.MaximumDuration > graphBudget || p.ManagedClients != nil ||
		p.WorkloadExchange != nil || p.HumanCodeExchange != nil || p.OwningClientIntrospection ||
		len(p.OIDCScopes.Scopes()) != 0 || len(p.SectorRegistrations) != 0 {
		return false
	}
	// Reference has no separate verification UI. Advertising another path would
	// send the device user to an endpoint this backend never registers.
	if !policy.Enabled || policy.VerificationURI != p.Issuer.String()+"/v1/oauth-server/device-inspect" ||
		policy.AuthorizationEndpoint != p.Issuer.String()+"/oauth2/device_authorization" ||
		policy.TokenEndpoint != p.Issuer.String()+"/oauth2/token" {
		return false
	}
	for _, client := range p.Clients {
		if !client.DeviceAuthorization || client.Workload != nil {
			return false
		}
	}
	return len(p.Clients) != 0
}

func sameReferenceOAuthAdmission(coordinator kernel.CoordinatorConfig, keys kernel.RequestKeyConfig, shared kernel.CommandQueryPolicy) bool {
	if coordinator.QueryPolicy == nil || coordinator.AdmissionPolicy == nil {
		return false
	}
	for _, policy := range []kernel.CommandQueryPolicy{keys.Policy, *coordinator.QueryPolicy, *coordinator.AdmissionPolicy} {
		if _, ok := policy.Clock.(clock.System); !ok || policy.PolicyVersion != shared.PolicyVersion ||
			!sameServerAuthorization(policy.Authorization, shared.Authorization) {
			return false
		}
	}
	return true
}

func (n *oauthDeviceState) check(ctx context.Context) error {
	state, err := n.directory.GetDirectoryAuthority(ctx, n.scope)
	if err != nil || !state.Enabled {
		if err := ctx.Err(); err != nil {
			return err
		}
		return identity.UnavailableError{}
	}
	return nil
}

func (n *oauthDeviceState) initialize(ctx context.Context, stores StoreSet) error {
	if err := n.check(ctx); err != nil {
		return err
	}
	if n.accessSigning != nil {
		if err := stores.requireOAuthAccessSigningMigration(ctx, n.schema); err != nil {
			return err
		}
	}
	aad, err := envelope.NewContext(map[string]string{"purpose": "identity.reference.oauth-device.key-readiness"})
	if err != nil {
		return identity.UnavailableError{}
	}
	sealed, err := n.crypto.Encrypt(ctx, envelope.EncryptRequest{Plaintext: []byte{1}, KeyReference: n.keyRef, Context: aad})
	if err != nil {
		return identity.UnavailableError{}
	}
	plain, err := n.crypto.Decrypt(ctx, envelope.DecryptRequest{Envelope: sealed, Context: aad})
	defer clear(plain)
	if err != nil || len(plain) != 1 || plain[0] != 1 {
		return identity.UnavailableError{}
	}
	return ctx.Err()
}

func (OAuthDeviceConfiguration) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("reference.OAuthDeviceConfiguration(redacted)"))
}
func (OAuthDeviceConfiguration) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (OAuthDeviceConfiguration) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}

// OAuthDeviceAdministration is the selected JWT access device issuer's
// in-process signing administration. Calls respect FeatureSet initialization
// and lifetime.
type OAuthDeviceAdministration struct{ state *storeState }

// OAuthDeviceAdministration returns the signing administration of a device
// issuer that uses JWT access. It mounts no route and begins no transaction;
// an opaque issuer has none.
func (f FeatureSet) OAuthDeviceAdministration() (OAuthDeviceAdministration, error) {
	if f.state == nil || f.state.features == nil || f.state.features.oauthDevice == nil || f.state.features.oauthDevice.accessSigning == nil {
		return OAuthDeviceAdministration{}, identity.UnavailableError{}
	}
	return OAuthDeviceAdministration(f), nil
}

// InstallAccessSigningKey registers an operator-supplied ES256 key through the
// native signing lifecycle. Installation alone neither publishes nor selects
// it; the JWKS route publishes it, and ActivateAccessSigningKey selects it.
func (a OAuthDeviceAdministration) InstallAccessSigningKey(ctx context.Context, kid string, key *ecdsa.PrivateKey) error {
	work, done, err := a.state.enterFeature(ctx, true)
	if err != nil {
		return err
	}
	defer done()
	return a.state.features.oauthDevice.accessSigning.Install(work, kid, key)
}

// PublishAccessSigningKeys durably publishes every installed key and returns
// the published public keys, as the JWKS route does on read.
func (a OAuthDeviceAdministration) PublishAccessSigningKeys(ctx context.Context) ([]oauth.PublicSigningKey, error) {
	work, done, err := a.state.enterFeature(ctx, true)
	if err != nil {
		return nil, err
	}
	defer done()
	return a.state.features.oauthDevice.accessSigning.PublicKeys(work)
}

// ActivateAccessSigningKey selects an already published key through the
// native lifecycle. It cannot activate out of order or bypass durable state.
func (a OAuthDeviceAdministration) ActivateAccessSigningKey(ctx context.Context, kid string) error {
	work, done, err := a.state.enterFeature(ctx, true)
	if err != nil {
		return err
	}
	defer done()
	return a.state.features.oauthDevice.accessSigning.Activate(work, kid)
}
