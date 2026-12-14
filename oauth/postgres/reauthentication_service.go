package postgres

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	bearerauth "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/oauth"
	kernel "github.com/faustbrian/go-identity/postgres"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	database "github.com/faustbrian/go-postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

// ReauthenticationConfig selects only generic OIDC and an existing original
// single-factor OAuth session. All policy, keys, origin and proof scope are
// trusted startup input. It enables no signin, link, HTTP or password mutation.
// The primary pool, clocks and providers are borrowed and must outlive calls.
// Install RP reauthentication, provider-authority, request-key/preparation,
// counter, capability, audit and session histories before selecting this owner.
type ReauthenticationConfig struct {
	Schema, ConfigurationID, PolicyID, Origin string
	Providers                                 []*oauth.OIDCProvider
	Session                                   sessionpg.SessionServiceConfig
	CSRFKeys                                  []session.CSRFKey
	Coordinator                               kernel.CoordinatorConfig
	Counters                                  riskpg.Config
	Capability                                capabilitypg.IssuerConfig
	CapabilityPreparation                     capabilitypg.IssuancePreparationConfig
	MaximumDuration, StateLifetime            time.Duration
	AuditRetentionPolicyVersion               uint64
	IntentKey                                 [32]byte
	CurrentStateKeyVersion                    uint32
	StateKeys                                 map[uint32][32]byte
	CurrentPKCEKeyVersion                     uint32
	PKCECommitmentKeys                        map[uint32][32]byte
	CurrentEnvelopeKey                        string
	EnvelopeKeys                              map[string][]byte
	SigningKey                                ReauthenticationSigningKey
	VerificationKeys                          map[string]ed25519.PublicKey
	Issuer, Environment, Audience             string
	// RetainFirstPasswordOrigin selects proof issuance for the native
	// first-password consumer. Install ReauthenticationConsumptionMigrationSource
	// before enabling it. This retains only the original transaction ID to
	// allow bounded re-admission, not provider tokens or a renewable authority.
	RetainFirstPasswordOrigin bool
}

// ReauthenticationStartRequest borrows exact current-session possession and an
// existing owned provider account. Account selection cannot replace the source
// session's authenticating provider credential. Caller input cannot select a
// provider endpoint, target action, proof method, audience or lifetime.
type ReauthenticationStartRequest struct {
	TenantID        identity.TenantID
	AccountID       identity.AccountID
	Session         bearerauth.BearerCredential
	CSRFToken       session.CSRFToken
	IdempotencyKey  identity.IdempotencyKey
	Caller          authorization.DecisionContext
	Origin, Network string
}

type ReauthenticationStartResult struct {
	CommandID     identity.CommandID
	TransactionID string
	Authorization oauth.AuthorizationRequest
	ExpiresAt     time.Time
}

// ReauthenticationCallbackRequest borrows original code/state and the same
// source-session possession. Input ownership remains with the caller. The
// transaction is selected by the original protected state, not by a user claim.
type ReauthenticationCallbackRequest struct {
	TenantID        identity.TenantID
	Input           identity.OAuthCallbackInput
	Session         bearerauth.BearerCredential
	CSRFToken       session.CSRFToken
	Caller          authorization.DecisionContext
	Origin, Network string
}

type ReauthenticationResult struct {
	Proof     auth.ReauthenticationProof
	CommandID identity.CommandID
	Outcome   identity.CommitOutcome
}

// ReauthenticationService has no background tasks, retained requests, tokens,
// alternate journal or user-authentication authority. Per-call contributors
// borrow the existing coordinator and native owners under its original Work.
type ReauthenticationService struct {
	pool       *database.Pool
	config     ReauthenticationConfig
	directory  *kernel.Repository
	sessions   *session.SessionService
	counters   *riskpg.Repository
	issuer     *capabilitypg.Issuer
	checkpoint *capabilitypg.IssuancePreparationCodec
	providers  map[string]*oauth.OIDCProvider
	envelopes  *envelope.Service
	verifiers  *rpVerifierCustody
	requestKey kernel.RequestKeyConfig
	intentKey  session.DigestKey
	intentCSRF session.CSRFKey
	profile    [32]byte
}

func NewReauthenticationService(pool *database.Pool, c ReauthenticationConfig) (*ReauthenticationService, error) {
	invalid := identity.InvalidInputError{Field: "oauth_reauthentication_configuration"}
	if pool == nil || pool.Raw() == nil || !rpSchemaName(c.Schema) || !rpASCII(c.ConfigurationID, 1, 96) || !rpASCII(c.PolicyID, 1, 128) || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second || c.StateLifetime < time.Minute || c.StateLifetime > 10*time.Minute || c.SigningKey.apply == nil || !rpASCII(c.Issuer, 1, 212) || !rpASCII(c.Environment, 1, 212) || !rpASCII(c.Audience, 1, 212) || c.IntentKey == ([32]byte{}) || c.AuditRetentionPolicyVersion == 0 || len(c.Providers) == 0 || len(c.Providers) > 32 || len(c.CSRFKeys) == 0 || len(c.CSRFKeys) > 4 || c.Session.Profile.AuthenticationMethod != "oauth" || c.Session.Profile.CredentialKind != identity.CredentialProvider || c.Session.Profile.CredentialOwner != "identity/oauth" || c.Session.Profile.Audience != c.Audience || c.Coordinator.QueryPolicy == nil || c.Coordinator.AdmissionPolicy == nil || c.Coordinator.QueryPolicy.PolicyVersion != c.Coordinator.AdmissionPolicy.PolicyVersion || c.Coordinator.MaximumDuration > c.MaximumDuration || c.CurrentStateKeyVersion == 0 || c.StateKeys[c.CurrentStateKeyVersion] == ([32]byte{}) || len(c.StateKeys) > 32 || len(c.PKCECommitmentKeys) > 32 {
		return nil, invalid
	}
	if _, err := oauth.NewValidatedCallbackURL(c.Origin, []string{c.Origin}); err != nil {
		return nil, invalid
	}
	origin, err := url.Parse(c.Origin)
	if err != nil || origin.Path != "" || origin.RawQuery != "" || origin.Fragment != "" {
		return nil, invalid
	}
	if c.SigningKey.public == nil || len(c.VerificationKeys) == 0 || len(c.VerificationKeys) > 32 {
		return nil, invalid
	}
	keyID, public := c.SigningKey.public()
	if !bytes.Equal(public, c.VerificationKeys[keyID]) {
		return nil, invalid
	}
	verification := make(map[string]ed25519.PublicKey, len(c.VerificationKeys))
	for id, key := range c.VerificationKeys {
		if !rpASCII(id, 1, 128) || len(key) != ed25519.PublicKeySize {
			return nil, invalid
		}
		verification[id] = bytes.Clone(key)
	}
	c.VerificationKeys = verification
	c.Coordinator.RetainedFingerprintKeys = maps.Clone(c.Coordinator.RetainedFingerprintKeys)
	query, admission := *c.Coordinator.QueryPolicy, *c.Coordinator.AdmissionPolicy
	c.Coordinator.QueryPolicy, c.Coordinator.AdmissionPolicy = &query, &admission
	if c.Coordinator.FinalAuthentication != nil {
		selected := *c.Coordinator.FinalAuthentication
		c.Coordinator.FinalAuthentication = &selected
	}
	c.Capability.RetainedReplayKeys = maps.Clone(c.Capability.RetainedReplayKeys)
	c.StateKeys, c.PKCECommitmentKeys = maps.Clone(c.StateKeys), maps.Clone(c.PKCECommitmentKeys)
	c.EnvelopeKeys = cloneRPEnvelopeKeys(c.EnvelopeKeys)
	c.Providers, c.CSRFKeys = slices.Clone(c.Providers), slices.Clone(c.CSRFKeys)
	c.Session.Validation.LookupKeys = slices.Clone(c.Session.Validation.LookupKeys)
	if c.Counters.CommandCounters != nil {
		counterConfig := *c.Counters.CommandCounters
		counterConfig.Keys = slices.Clone(counterConfig.Keys)
		c.Counters.CommandCounters = &counterConfig
	}
	providers := make(map[string]*oauth.OIDCProvider, len(c.Providers))
	profiles := make(map[string]oauth.ProviderProfile, len(c.Providers))
	for _, provider := range c.Providers {
		if provider == nil {
			return nil, invalid
		}
		p := provider.Profile()
		if p.GoogleAccounts || p.ValidateQueryCallback() != nil || providers[p.ID] != nil {
			return nil, invalid
		}
		if _, err := newRPVerifierBinding("configuration", p, "AAAAAAAAAAAAAAAAAAAAAQ", [32]byte{1}, "identity.oauth.reauthentication-start"); err != nil {
			return nil, invalid
		}
		providers[p.ID], profiles[p.ID] = provider, p
	}
	commitments := make(map[uint32][]byte, len(c.PKCECommitmentKeys))
	for version, key := range c.PKCECommitmentKeys {
		commitments[version] = bytes.Clone(key[:])
	}
	defer func() {
		for _, key := range commitments {
			clear(key)
		}
	}()
	for version, state := range c.StateKeys {
		if version == 0 || state == ([32]byte{}) || state == c.IntentKey {
			return nil, invalid
		}
		for _, pkce := range c.PKCECommitmentKeys {
			if pkce == state || pkce == c.IntentKey {
				return nil, invalid
			}
		}
		for _, key := range c.EnvelopeKeys {
			if bytes.Equal(key, state[:]) || bytes.Equal(key, c.IntentKey[:]) {
				return nil, invalid
			}
		}
	}
	verifiers, err := newRPVerifierCustody(rpVerifierKeyConfig{CurrentEnvelopeKey: c.CurrentEnvelopeKey, EnvelopeKeys: c.EnvelopeKeys, CurrentCommitmentVersion: c.CurrentPKCEKeyVersion, CommitmentKeys: commitments})
	if err != nil {
		return nil, invalid
	}
	keys, err := keyring.New(c.EnvelopeKeys)
	if err != nil {
		return nil, invalid
	}
	envelopes, err := envelope.NewService(keys)
	if err != nil {
		return nil, invalid
	}
	reader, err := sessionpg.NewSessionService(pool, c.Session)
	if err != nil {
		return nil, invalid
	}
	directory, err := kernel.NewRepository(pool, kernel.Config{MaximumDuration: c.Session.Repository.MaximumDuration})
	if err != nil {
		return nil, invalid
	}
	c.Counters.RetainCounterKeyVersions = true
	counters, err := riskpg.NewRepository(c.Counters)
	if err != nil || c.Counters.CommandCounters == nil {
		return nil, invalid
	}
	issuer, err := capabilitypg.NewIssuer(c.Capability)
	if err != nil {
		return nil, invalid
	}
	checkpoint, err := capabilitypg.NewIssuancePreparationCodec(issuer, c.CapabilityPreparation)
	if err != nil {
		return nil, invalid
	}
	requestKey, err := kernel.NewRequestKeyConfig(c.ConfigurationID+".reauthentication", c.IntentKey, admission)
	if err != nil {
		return nil, invalid
	}
	raw, err := hkdf.Key(sha256.New, c.IntentKey[:], nil, "identity/oauth/reauthentication-session-intent/v1", 32)
	if err != nil {
		return nil, invalid
	}
	intentKey, err := session.NewDigestKey(1, raw)
	clear(raw)
	if err != nil {
		return nil, invalid
	}
	raw, err = hkdf.Key(sha256.New, c.IntentKey[:], nil, "identity/oauth/reauthentication-csrf-intent/v1", 32)
	if err != nil {
		return nil, invalid
	}
	intentCSRF, err := session.NewCSRFKey(1, raw)
	clear(raw)
	if err != nil {
		return nil, invalid
	}
	frame, err := json.Marshal(struct {
		Schema, ID, Policy, Origin, Issuer, Environment, Audience string
		Providers                                                 map[string]oauth.ProviderProfile
		Session                                                   rpStoredSessionProfile
		TTL                                                       time.Duration
		PolicyVersion                                             uint64
	}{c.Schema, c.ConfigurationID, c.PolicyID, c.Origin, c.Issuer, c.Environment, c.Audience, profiles, rpStoredSessionProfile(c.Session.Profile), c.StateLifetime, admission.PolicyVersion})
	if err != nil {
		return nil, invalid
	}
	profile := sha256.Sum256(frame)
	clear(frame)
	service := &ReauthenticationService{pool: pool, config: c, directory: directory, sessions: reader, counters: counters, issuer: issuer, checkpoint: checkpoint, providers: providers, envelopes: envelopes, verifiers: verifiers, requestKey: requestKey, intentKey: intentKey, intentCSRF: intentCSRF, profile: profile}
	if _, _, err := service.coordinator(&reauthenticationStartPhase{service: service}, true); err != nil {
		return nil, invalid
	}
	if _, _, err := service.coordinator(&reauthenticationPhase{service: service}, false); err != nil {
		return nil, invalid
	}
	return service, nil
}

func (s *ReauthenticationService) ready() bool {
	return s != nil && s.pool != nil && s.pool.Raw() != nil && s.directory != nil && s.sessions != nil && s.config.Coordinator.AdmissionPolicy != nil && s.config.Coordinator.QueryPolicy != nil
}

func reauthenticationPanic[T any](out *T, err *error) {
	if recover() != nil {
		var zero T
		*out = zero
		*err = identity.UnavailableError{}
	}
}

func (s *ReauthenticationService) coordinator(owner kernel.FeatureExecutionContributor, issuance bool) (*kernel.Coordinator, *kernel.ContributorRegistry, error) {
	auditing, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		return nil, nil, err
	}
	lifecycle, err := lifecyclepg.NewContributor()
	if err != nil {
		return nil, nil, err
	}
	contributors := []kernel.Contributor{s.directory, auditing, lifecycle, s.counters, owner}
	if issuance {
		contributors = append(contributors, s.issuer)
	} else {
		contributors = append(contributors, capabilitypg.NewParticipant())
	}
	registry, err := kernel.NewContributorRegistry(contributors)
	if err != nil {
		return nil, nil, err
	}
	coordinator, err := kernel.NewCoordinatorWithRequestKeys(s.pool, registry, s.config.Coordinator, s.requestKey)
	return coordinator, registry, err
}

func (ReauthenticationConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauthpostgres.ReauthenticationConfig(redacted)"))
}
func (ReauthenticationConfig) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_configuration"}
}
func (c ReauthenticationConfig) MarshalText() ([]byte, error) { return c.MarshalJSON() }
func (*ReauthenticationService) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauthpostgres.ReauthenticationService(redacted)"))
}
func (*ReauthenticationService) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_configuration"}
}
func (s *ReauthenticationService) MarshalText() ([]byte, error) { return s.MarshalJSON() }
func (ReauthenticationResult) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauthpostgres.ReauthenticationResult(redacted)"))
}
func (ReauthenticationResult) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_result"}
}
func (r ReauthenticationResult) MarshalText() ([]byte, error) { return r.MarshalJSON() }
func (ReauthenticationStartRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauthpostgres.ReauthenticationStartRequest(redacted)"))
}
func (ReauthenticationStartRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_request"}
}
func (r ReauthenticationStartRequest) MarshalText() ([]byte, error) { return r.MarshalJSON() }
func (ReauthenticationStartResult) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauthpostgres.ReauthenticationStartResult(redacted)"))
}
func (ReauthenticationStartResult) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_result"}
}
func (r ReauthenticationStartResult) MarshalText() ([]byte, error) { return r.MarshalJSON() }
func (ReauthenticationCallbackRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauthpostgres.ReauthenticationCallbackRequest(redacted)"))
}
func (ReauthenticationCallbackRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_request"}
}
func (r ReauthenticationCallbackRequest) MarshalText() ([]byte, error) { return r.MarshalJSON() }
