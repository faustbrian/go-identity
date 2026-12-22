package postgres

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/netip"
	"reflect"
	"time"

	bearerauth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	"github.com/faustbrian/go-identity/oauth"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

type reauthenticationStoredCredential kernel.CredentialAdmission
type reauthenticationAccount struct {
	Account           identity.Account
	SocialLinkVersion uint64
	Credential        reauthenticationStoredCredential
}

func storeReauthenticationAccount(a kernel.ProviderAccountAdmission) reauthenticationAccount {
	return reauthenticationAccount{a.Account, a.SocialLinkVersion, reauthenticationStoredCredential(a.Credential)}
}
func (a reauthenticationAccount) native() kernel.ProviderAccountAdmission {
	return kernel.ProviderAccountAdmission{Account: a.Account, SocialLinkVersion: a.SocialLinkVersion, Credential: kernel.CredentialAdmission(a.Credential)}
}

// Every field below is authenticated inside native encrypted custody. These
// projections must not be used as evidence or copied into transport responses.
type reauthenticationStartInput struct {
	Binding                        rpStoredBinding
	Profile                        [32]byte
	Intent, Session                []identity.FeatureField
	Account                        reauthenticationAccount
	Provider                       oauth.ProviderProfile
	ProviderEpoch                  uint64
	Started, ValidUntil, ExpiresAt time.Time
	Network                        string
	CounterVersions                []uint32
}

func (i reauthenticationStartInput) binding() identity.CommandBinding {
	return identity.CommandBinding(i.Binding)
}
func (i reauthenticationStartInput) original() (session.Session, error) {
	b := i.binding()
	return sessionpg.OriginalSessionFromFields(b.TenantID, b.UserID, i.Session)
}

type reauthenticationStartPhase struct {
	service *ReauthenticationService
	request ReauthenticationStartRequest
	input   *reauthenticationStartInput
}

func (*reauthenticationStartPhase) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "identity/oauth/postgres", ContractID: "identity.oauth.rp-initiation", Version: 1}
}
func (*reauthenticationStartPhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{kernel.OAuthRPReauthenticationStartOperation()}
}
func (p *reauthenticationStartPhase) registration() kernel.FeatureRegistration {
	return kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: kernel.OAuthRPReauthenticationStartOperation()}
}

func (s *ReauthenticationService) validateCaller(tenant identity.TenantID, bearer bearerauth.BearerCredential, csrf session.CSRFToken, caller authorization.DecisionContext, origin, network, action string) error {
	ip, err := netip.ParseAddr(network)
	_, tokenErr := session.ParseToken(bearer.Token())
	if err != nil || ip.Zone() != "" || ip.IsUnspecified() || ip.IsMulticast() || ip.String() != network || tokenErr != nil || csrf == (session.CSRFToken{}) || origin != s.config.Origin || caller.Validate() != nil || caller.PolicyRevision != authorization.Revision(s.config.Coordinator.AdmissionPolicy.PolicyVersion) || caller.Request.Tenant != authorization.TenantID(tenant) || caller.Request.Subject.Kind != authorization.SubjectUser || caller.Request.Action != authorization.Action(action) || caller.Request.Resource.Type != "identity.user" || caller.Request.Resource.ID != authorization.ResourceID(caller.Request.Subject.ID) {
		return identity.ForbiddenError{}
	}
	return nil
}
func (s *ReauthenticationService) possesses(tenant identity.TenantID, bearer bearerauth.BearerCredential, csrf session.CSRFToken, original session.Session) bool {
	spec, err := original.Bindings()
	if err != nil || spec.TenantID != tenant {
		return false
	}
	token, err := session.ParseToken(bearer.Token())
	if err != nil {
		return false
	}
	matched := false
	for _, key := range s.config.Session.Validation.LookupKeys {
		digest, e := token.Digest(key, string(tenant))
		if e == nil && digest == spec.Lookup {
			matched = true
		}
	}
	if !matched {
		return false
	}
	for _, key := range s.config.CSRFKeys {
		if original.CSRFState().Check(session.CSRFBinding{TenantID: tenant, SessionID: spec.SessionID, SessionVersion: spec.Version}, csrf, key) == nil {
			return true
		}
	}
	return false
}
func (s *ReauthenticationService) readOriginal(ctx context.Context, tenant identity.TenantID, bearer bearerauth.BearerCredential, csrf session.CSRFToken, user identity.UserID) (session.GetResult, error) {
	return s.readOriginalSession(ctx, tenant, bearer, csrf, user, false)
}

// readOriginalSession reads and checks the original session. In definite
// (keyed preparation) mode a session for another user or failed bearer or
// CSRF possession is ProofDeniedError; an unauthenticated or expired session
// stays a retryable ForbiddenError.
func (s *ReauthenticationService) readOriginalSession(ctx context.Context, tenant identity.TenantID, bearer bearerauth.BearerCredential, csrf session.CSRFToken, user identity.UserID, definite bool) (session.GetResult, error) {
	token, err := session.ParseToken(bearer.Token())
	if err != nil {
		return session.GetResult{}, identity.ForbiddenError{}
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		return session.GetResult{}, identity.ForbiddenError{}
	}
	observed, err := s.sessions.Get(ctx, session.GetRequest{TenantID: tenant, Credential: credential})
	if err != nil {
		return session.GetResult{}, err
	}
	spec, err := observed.Session.Bindings()
	if err != nil || !observed.Authenticated || observed.ValidateAt(s.config.Session.Validation.Clock.Now()) != nil {
		return session.GetResult{}, identity.ForbiddenError{}
	}
	if spec.UserID != user || !s.possesses(tenant, bearer, csrf, observed.Session) {
		if definite {
			return session.GetResult{}, identity.ProofDeniedError{}
		}
		return session.GetResult{}, identity.ForbiddenError{}
	}
	if err := mfapg.ReadOAuthSessionFactors(ctx, s.pool, observed.Session, s.config.Session.Repository.MaximumDuration); err != nil {
		return session.GetResult{}, err
	}
	return observed, nil
}
func (s *ReauthenticationService) authorize(ctx context.Context, caller authorization.DecisionContext, at time.Time) error {
	caller = caller.Clone()
	caller.Request.Environment.Time = at
	decision, err := s.config.Coordinator.AdmissionPolicy.Authorization.Decide(ctx, caller)
	if err != nil {
		return err
	}
	if decision.Outcome != authorization.Allow || uint64(decision.Revision) != s.config.Coordinator.AdmissionPolicy.PolicyVersion {
		return identity.ForbiddenError{}
	}
	return nil
}

func (s *ReauthenticationService) startIntent(r ReauthenticationStartRequest) (identity.RequestIntent, error) {
	token, err := session.ParseToken(r.Session.Token())
	if err != nil {
		return identity.RequestIntent{}, err
	}
	digest, err := token.Digest(s.intentKey, string(r.TenantID))
	if err != nil {
		return identity.RequestIntent{}, err
	}
	csrf, err := r.CSRFToken.Digest(s.intentCSRF, session.CSRFBinding{TenantID: r.TenantID, SessionID: "oauth-reauthentication-intent-v1", SessionVersion: 1})
	if err != nil {
		return identity.RequestIntent{}, err
	}
	state, err := csrf.Bindings()
	if err != nil {
		return identity.RequestIntent{}, err
	}
	caller := r.Caller.Clone()
	caller.Request.Environment.Time = time.Time{}
	wire, err := json.Marshal(struct {
		Tenant          identity.TenantID
		Account         identity.AccountID
		Session         session.TokenDigest
		CSRF            session.CSRFStateSpec
		Caller          authorization.DecisionContext
		Origin, Network string
	}{r.TenantID, r.AccountID, digest, state, caller, r.Origin, r.Network})
	if err != nil {
		return identity.RequestIntent{}, err
	}
	defer clear(wire)
	mac := hmac.New(sha256.New, s.config.IntentKey[:])
	_, _ = mac.Write([]byte("identity-oauth-reauthentication-start-intent-v1\x00"))
	_, _ = mac.Write(wire)
	return identity.NewRequestIntent([]identity.FeatureField{{Name: "profile", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: s.profile[:]}}, {Name: "input", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: mac.Sum(nil)}}})
}

func (p *reauthenticationStartPhase) inputAAD(k kernel.RequestKeyPreparationBinding) (envelope.Context, error) {
	if k.Feature != p.registration() || k.Namespace != p.service.requestKey.Namespace || k.Scope.Method != "POST" || k.Scope.RouteID != "identity.oauth.reauthentication-start" || k.Scope.TenantID != p.request.TenantID || k.Scope.ActorID != identity.ActorID(p.request.Caller.Request.Subject.ID) || k.Scope.ActorKind != authorization.SubjectUser || k.PolicyVersion != p.service.requestKey.Policy.PolicyVersion || k.IntentDigest == ([32]byte{}) {
		return envelope.Context{}, identity.ForbiddenError{}
	}
	return p.service.aad("start-input", struct {
		Key     rpStoredKey
		Profile [32]byte
	}{rpStoredKey(k), p.service.profile})
}
func (p *reauthenticationStartPhase) PrepareRequestKey(ctx context.Context, k kernel.RequestKeyPreparationBinding, intent identity.RequestIntent) ([]byte, error) {
	s, r := p.service, p.request
	aad, err := p.inputAAD(k)
	if err != nil {
		return nil, err
	}
	var now time.Time
	if err := s.pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return nil, reauthenticationReadError(ctx)
	}
	now = now.UTC()
	observed, err := s.readOriginalSession(ctx, r.TenantID, r.Session, r.CSRFToken, identity.UserID(r.Caller.Request.Subject.ID), true)
	if err != nil {
		return nil, err
	}
	caller := r.Caller.Clone()
	caller.Request.Environment.Time = now
	decision, err := s.config.Coordinator.AdmissionPolicy.Authorization.Decide(ctx, caller)
	if err := keyedDecisionFailure(ctx, decision, err, s.config.Coordinator.AdmissionPolicy.PolicyVersion); err != nil {
		return nil, err
	}
	spec, _ := observed.Session.Bindings()
	op := kernel.OAuthRPReauthenticationStartOperation()
	b := identity.CommandBinding{CommandID: k.Admission.CommandID, TenantID: r.TenantID, UserID: spec.UserID, ActorID: identity.ActorID(spec.UserID), ActorKind: authorization.SubjectUser, RecordID: string(k.Admission.CommandID), OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: s.config.PolicyID, PolicyVersion: k.PolicyVersion, CorrelationID: string(k.Admission.CommandID)}
	_, credential, _, err := sessionpg.OriginalOAuthSessionAdmission(s.config.Session.Profile, observed.Session, b)
	if err != nil {
		return nil, err
	}
	account, err := s.directory.GetOwnedProviderAccount(ctx, r.TenantID, spec.UserID, r.AccountID)
	if err != nil {
		return nil, err
	}
	if !sameCredentialIdentity(account.Credential.Credential, credential.Credential) {
		return nil, identity.ProofDeniedError{}
	}
	// Version or authority-epoch drift on the session's own credential is
	// stale state, so it stays a retryable ForbiddenError.
	if account.Credential != credential {
		return nil, identity.ForbiddenError{}
	}
	provider := s.providers[account.Account.Provider]
	if provider == nil || provider.Profile().Issuer != account.Account.Issuer {
		return nil, identity.ForbiddenError{}
	}
	authority, err := NewProviderAuthority(s.pool, s.config.Schema, s.config.MaximumDuration)
	if err != nil {
		return nil, err
	}
	current, err := authority.Current(ctx, ProviderAuthorityKey{TenantID: r.TenantID, ProviderID: account.Account.Provider})
	if err != nil || !current.Enabled || current.ProfileVersion != provider.Profile().Version {
		return nil, identity.ForbiddenError{}
	}
	fields, err := sessionpg.OriginalSessionFields(observed.Session)
	if err != nil {
		return nil, err
	}
	originalIntent, ok := intent.Fields()
	if !ok {
		return nil, identity.ForbiddenError{}
	}
	lifetime, err := observed.Session.Lifetime(now)
	if err != nil {
		return nil, err
	}
	expires := now.Add(s.config.StateLifetime).UTC().Truncate(time.Second)
	if lifetime.ExpiresAt.Before(expires) {
		expires = lifetime.ExpiresAt.UTC().Truncate(time.Second)
	}
	if !expires.After(now) {
		return nil, identity.ForbiddenError{}
	}
	until := now.Add(20 * time.Second)
	if observed.ValidUntil().Before(until) {
		until = observed.ValidUntil()
	}
	versions := make([]uint32, len(s.config.Counters.CommandCounters.Keys))
	for n, key := range s.config.Counters.CommandCounters.Keys {
		versions[n] = key.Version()
	}
	input := reauthenticationStartInput{Binding: rpStoredBinding(b), Profile: s.profile, Intent: originalIntent, Session: fields, Account: storeReauthenticationAccount(account), Provider: provider.Profile(), ProviderEpoch: current.Version, Started: now, ValidUntil: until, ExpiresAt: expires, Network: r.Network, CounterVersions: versions}
	return s.seal(ctx, aad, input)
}
func (p *reauthenticationStartPhase) openInput(ctx context.Context, k kernel.RequestKeyPreparationBinding, wire []byte) (reauthenticationStartInput, error) {
	var input reauthenticationStartInput
	aad, err := p.inputAAD(k)
	if err != nil {
		return input, err
	}
	if err := p.service.open(ctx, aad, wire, 256<<10, &input); err != nil {
		return input, err
	}
	b := input.binding()
	intent, err := p.service.startIntent(p.request)
	actual, _ := intent.Fields()
	if err != nil || input.Profile != p.service.profile || b.CommandID != k.Admission.CommandID || b.TenantID != k.Scope.TenantID || b.ActorID != k.Scope.ActorID || b.ValidateFor(kernel.OAuthRPReauthenticationStartOperation()) != nil || !sameRPFields(input.Intent, actual) || input.Account.Account.ID != p.request.AccountID || input.ProviderEpoch == 0 || !input.ExpiresAt.After(input.Started) || !input.ValidUntil.After(input.Started) || input.ValidUntil.After(input.Started.Add(20*time.Second)) {
		return reauthenticationStartInput{}, identity.ForbiddenError{}
	}
	return input, nil
}
func (p *reauthenticationStartPhase) command() (identity.Command, kernel.CommandCounterPlan, error) {
	if p.input == nil {
		return identity.Command{}, kernel.CommandCounterPlan{}, identity.ForbiddenError{}
	}
	wire, err := json.Marshal(p.input)
	if err != nil {
		return identity.Command{}, kernel.CommandCounterPlan{}, err
	}
	digest := sha256.Sum256(wire)
	clear(wire)
	fields := append([]identity.FeatureField(nil), p.input.Session...)
	fields = append(fields, identity.FeatureField{Name: "oauth.reauthentication-input", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest[:]}})
	command, err := identity.NewFeatureSessionCommand(identity.FeatureCommandSpec{Binding: p.input.binding(), Operation: kernel.OAuthRPReauthenticationStartOperation(), Fields: fields}, p.request.Session)
	if err != nil {
		return identity.Command{}, kernel.CommandCounterPlan{}, err
	}
	original, err := p.input.original()
	if err != nil {
		return identity.Command{}, kernel.CommandCounterPlan{}, err
	}
	spec, _ := original.Bindings()
	return p.service.counters.PrepareCommandCountersWithRetainedKeys(command, risk.Subject{User: string(spec.UserID), Session: spec.SessionID, Network: p.input.Network}, p.input.Started, p.input.CounterVersions)
}

// Start returns the original redirect only after acknowledged atomic native
// initiation. Same-key retries retain original session, account, provider epoch,
// state, nonce, S256 and exclusive deadline; they cannot select another intent.
func (s *ReauthenticationService) Start(ctx context.Context, r ReauthenticationStartRequest) (out ReauthenticationStartResult, err error) {
	defer reauthenticationPanic(&out, &err)
	if !s.ready() || ctx == nil || s.validateCaller(r.TenantID, r.Session, r.CSRFToken, r.Caller, r.Origin, r.Network, "identity.oauth.reauthentication-start") != nil || r.IdempotencyKey == (identity.IdempotencyKey{}) {
		return ReauthenticationStartResult{}, identity.ForbiddenError{}
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	intent, err := s.startIntent(r)
	if err != nil {
		return ReauthenticationStartResult{}, err
	}
	p := &reauthenticationStartPhase{service: s, request: r}
	coordinator, _, err := s.coordinator(p, true)
	if err != nil {
		return ReauthenticationStartResult{}, err
	}
	scope := kernel.RequestKeyScope{TenantID: r.TenantID, ActorID: identity.ActorID(r.Caller.Request.Subject.ID), ActorKind: authorization.SubjectUser, Method: "POST", RouteID: "identity.oauth.reauthentication-start"}
	caller := r.Caller.Clone()
	caller.Request.Resource = authorization.Resource{Type: "identity.request-admission", ID: authorization.ResourceID(scope.RouteID)}
	key, wire, err := coordinator.ResolvePreparedRequestKey(ctx, scope, r.IdempotencyKey, intent, caller, p.registration(), p)
	if err != nil {
		return ReauthenticationStartResult{}, err
	}
	defer clear(wire)
	input, err := p.openInput(ctx, key, wire)
	if err != nil {
		return ReauthenticationStartResult{}, err
	}
	p.input = &input
	coordinator, registry, err := s.coordinator(p, true)
	if err != nil {
		return ReauthenticationStartResult{}, err
	}
	command, counter, err := p.command()
	if err != nil {
		return ReauthenticationStartResult{}, err
	}
	plan, err := p.plan(ctx, registry, counter)
	if err != nil {
		return ReauthenticationStartResult{}, err
	}
	plan, err = coordinator.PrepareFeaturePreparationPlan(command, plan)
	if err != nil {
		return ReauthenticationStartResult{}, err
	}
	result, err := coordinator.ExecutePreparedFeature(ctx, command, plan)
	if err != nil {
		return ReauthenticationStartResult{}, err
	}
	if result.Outcome != identity.CommitOutcomeCommitted {
		return ReauthenticationStartResult{}, identity.UnknownCommitError{CommandID: input.binding().CommandID}
	}
	return p.committed(ctx)
}

func (s *ReauthenticationService) aad(kind string, value any) (envelope.Context, error) {
	wire, err := json.Marshal(value)
	if err != nil {
		return envelope.Context{}, identity.ForbiddenError{}
	}
	digest := sha256.Sum256(wire)
	clear(wire)
	return envelope.NewContext(map[string]string{"profile": "identity-oauth-reauthentication-" + kind + "-v1", "binding": base64.RawURLEncoding.EncodeToString(digest[:])})
}
func (s *ReauthenticationService) seal(ctx context.Context, aad envelope.Context, value any) ([]byte, error) {
	wire, err := json.Marshal(value)
	if err != nil || len(wire) > 768<<10 {
		return nil, identity.ForbiddenError{}
	}
	defer clear(wire)
	return s.sealBytes(ctx, aad, wire)
}
func (s *ReauthenticationService) sealBytes(ctx context.Context, aad envelope.Context, wire []byte) ([]byte, error) {
	sealed, err := s.envelopes.Encrypt(ctx, envelope.EncryptRequest{Plaintext: wire, KeyReference: s.config.CurrentEnvelopeKey, Context: aad})
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return sealed.MarshalBinary()
}
func (s *ReauthenticationService) openBytes(ctx context.Context, aad envelope.Context, wire []byte, maximum int) ([]byte, error) {
	if len(wire) == 0 || len(wire) > maximum {
		return nil, identity.ForbiddenError{}
	}
	sealed, err := envelope.ParseEnvelope(wire)
	if err != nil {
		return nil, identity.ForbiddenError{}
	}
	plain, err := s.envelopes.Decrypt(ctx, envelope.DecryptRequest{Envelope: sealed, Context: aad})
	if err != nil || len(plain) > maximum {
		clear(plain)
		return nil, identity.ForbiddenError{}
	}
	return plain, nil
}
func (s *ReauthenticationService) open(ctx context.Context, aad envelope.Context, wire []byte, maximum int, value any) error {
	plain, err := s.openBytes(ctx, aad, wire, maximum)
	if err != nil {
		return err
	}
	defer clear(plain)
	return decodeRPOutput(plain, value)
}

func (s *ReauthenticationService) checkOriginal(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, input reauthenticationStartInput, command identity.Command, bearer bearerauth.BearerCredential, csrf session.CSRFToken) error {
	original, err := s.checkOriginalSessionAuthority(ctx, w, owner, input, bearer, csrf)
	if err != nil {
		return err
	}
	if err := mfapg.RequireOAuthReauthenticationFactors(ctx, w, owner, original); err != nil {
		return err
	}
	return s.checkOriginalProviderAuthority(ctx, w, input)
}

func (s *ReauthenticationService) checkOriginalSessionAuthority(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, input reauthenticationStartInput, bearer bearerauth.BearerCredential, csrf session.CSRFToken) (session.Session, error) {
	b, _, _, err := w.FeatureScope(owner)
	original, e := input.original()
	if err != nil || e != nil || b.TenantID != input.binding().TenantID || b.UserID != input.binding().UserID || !s.possesses(b.TenantID, bearer, csrf, original) {
		return session.Session{}, identity.ForbiddenError{}
	}
	directory, credential, policy, err := sessionpg.OriginalOAuthSessionAdmission(s.config.Session.Profile, original, b)
	if err != nil || credential != kernel.CredentialAdmission(input.Account.Credential) {
		return session.Session{}, identity.ForbiddenError{}
	}
	if err := w.RequireActiveDirectoryAuthority(ctx, owner, directory); err != nil {
		return session.Session{}, err
	}
	if _, err := w.RequireActiveProviderAccount(ctx, owner, input.Account.native()); err != nil {
		return session.Session{}, err
	}
	if err := w.RequireActiveUserAuthorization(ctx, owner, policy); err != nil {
		return session.Session{}, err
	}
	if err := sessionpg.RequireSession(ctx, w, s.config.Session.Repository, original); err != nil {
		return session.Session{}, err
	}
	return original, nil
}

func (s *ReauthenticationService) checkOriginalProviderAuthority(ctx context.Context, w kernel.Work, input reauthenticationStartInput) error {
	provider := s.providers[input.Provider.ID]
	if provider == nil || !reflect.DeepEqual(provider.Profile(), input.Provider) {
		return identity.ForbiddenError{}
	}
	rows, err := w.Query(ctx, `SELECT version::text,profile_version::text,enabled FROM `+rpQuotedSchema(s.config.Schema)+`.provider_authorities WHERE tenant_id=$1 AND provider_id=$2 FOR SHARE`, string(input.binding().TenantID), input.Provider.ID)
	if err != nil {
		return err
	}
	defer rows.Close()
	var epoch, profile string
	var enabled bool
	if !rows.Next() || rows.Scan(&epoch, &profile, &enabled) != nil || rows.Next() || rows.Err() != nil || !enabled || epoch != versionDecimal(input.ProviderEpoch) || profile != versionDecimal(input.Provider.Version) {
		return identity.ForbiddenError{}
	}
	return nil
}
