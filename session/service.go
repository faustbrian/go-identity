package session

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
)

var (
	// ErrInvalidInput rejects malformed session operation input without scope data.
	ErrInvalidInput = errors.New("session: invalid input")
	// ErrUnauthenticated denies absent, expired or inactive session authority.
	ErrUnauthenticated = errors.New("session: unauthenticated")
	// ErrUnavailable redacts unavailable or inconsistent authoritative reads.
	ErrUnavailable = errors.New("session: unavailable")
)

// CredentialKind identifies transport, never authentication strength or grants.
type CredentialKind uint8

const (
	// CredentialCookie requires browser transport to enforce its CSRF policy.
	CredentialCookie CredentialKind = iota + 1
	// CredentialBearer selects explicit header transport without cookie fallback.
	CredentialBearer
)

// Credential privately retains one canonical token and an exact transport.
// Zero is invalid. Copies share Token custody; no credential bytes are exposed.
// Parsing transport and rejecting mixed cookie/header sources belongs to HTTP.
type Credential struct {
	kind  CredentialKind
	token Token
}

// NewCredential selects one transport for an already parsed bounded Token.
// This grants no session authority and does not reveal or consume the token.
func NewCredential(kind CredentialKind, token Token) (Credential, error) {
	if (kind != CredentialCookie && kind != CredentialBearer) || token.state == nil {
		return Credential{}, ErrInvalidInput
	}
	return Credential{kind: kind, token: token}, nil
}

// ParseCredential parses wire with ParseToken and selects kind for it, so a
// transport has one refusal for an unusable credential instead of a parse
// and a selection that can each fail. It grants no session authority and does
// not reveal or consume the token.
func ParseCredential(kind CredentialKind, wire string) (Credential, error) {
	if kind != CredentialCookie && kind != CredentialBearer {
		return Credential{}, ErrInvalidInput
	}
	token, err := ParseToken(wire)
	if err != nil {
		return Credential{}, err
	}
	return Credential{kind: kind, token: token}, nil
}

// Kind returns the retained transport; zero returns zero.
func (c Credential) Kind() CredentialKind { return c.kind }

// Digest derives the existing tenant-bound lookup commitment without exposing
// or consuming the original bearer. It permits owned adapters to prove original
// possession for exact metadata-only recovery after that operation revokes its
// own session. A digest grants no active session, current authority or permission
// to reexecute: those require the appropriate primary reader and native checks.
// Zero/unknown transport, absent token/key and invalid tenant fail closed. Copies
// retain Token's concurrent-safe custody; this method performs no IO or entropy.
func (c Credential) Digest(key DigestKey, tenant string) (TokenDigest, error) {
	if c.kind != CredentialCookie && c.kind != CredentialBearer || c.token.state == nil || !authorityKey(tenant, 128) {
		return TokenDigest{}, ErrInvalidInput
	}
	return c.token.Digest(key, tenant)
}

// StorageProfile declares a deployment capability, not an automatic fallback.
type StorageProfile uint8

const (
	// StorageStatefulOpaque uses digest-indexed durable primary authority.
	StorageStatefulOpaque StorageProfile = iota + 1
	// StorageSecondary requires a separately implemented bounded projection.
	StorageSecondary
	// StorageCookieCache requires a separately implemented authenticated cache.
	StorageCookieCache
	// StorageStateless requires a separately implemented codec/invalidation policy.
	StorageStateless
)

// SessionLookup is one bounded, caller-owned observation request. Digests has
// 1..4 server-selected distinct positive key versions. No raw bearer is sent to
// storage. The reader must bind every returned row to this exact tenant/digest,
// reject multiple matches, and never authenticate on a prefix. Do not log it.
type SessionLookup struct {
	TenantID identity.TenantID
	Digests  []TokenDigest
}

// SessionObservation is a trusted owned-reader projection, not public proof.
// Active asserts that the record, family, credential and every applicable
// authority are active on the primary, with exact owner-derived scope keys.
// Current is the one complete vector, not partial enrichment. The reader must
// compare the authenticating credential ID/version as well as aggregate versions.
// ReadStartedAt is the earliest contributing authoritative read start; ValidUntil
// is exclusive, no later than 20 seconds after that start. Copies/projections
// must preserve both timestamps. Missing/inactive returns Active false;
// incomplete infrastructure returns an error, not an active structural record.
type SessionObservation struct {
	Session                   Session
	Current                   AuthoritySnapshot
	Active                    bool
	ReadStartedAt, ValidUntil time.Time
}

// SessionReader is implemented by the owned session adapter, not an application
// domain store. ObserveSession must honor ctx, be concurrency-safe, use primary
// authority and perform no network policy callback while holding store locks.
// It does not issue/rotate a token, update activity or consume proof. A returned
// projection is trusted only through the immutable configured composition.
type SessionReader interface {
	ObserveSession(context.Context, SessionLookup) (SessionObservation, error)
}

// ServiceConfig selects stateful opaque validation only. Profile must explicitly
// be StorageStatefulOpaque; other profiles fail rather than emulate revocation.
// LookupKeys has 1..4 independent retained keys with distinct positive versions.
// Audience is 1..256 visible ASCII bytes. MaximumDuration is 1ms..5s and
// ClockUncertainty is 1ms..5s; their sum must fit the shared-issuer 10s budget.
// Clock is trusted, nonblocking and concurrency-safe. All dependencies remain
// borrowed and must outlive calls; construction copies key selection without IO.
type ServiceConfig struct {
	Profile                           StorageProfile
	Audience                          string
	Clock                             IssuerClock
	MaximumDuration, ClockUncertainty time.Duration
	LookupKeys                        []DigestKey
}

// SessionService owns bounded credential lookup, exact current-vector comparison
// and original-validity/lifetime admission. It holds no store locks, cache,
// goroutines, transactions or authorization engine. Get is authentication only;
// callers must separately authorize each protected action with current policy.
type SessionService struct {
	reader                 SessionReader
	config                 ServiceConfig
	method                 AuthenticationKind
	methods                uint8
	cacheProfile           string
	organizationBearerOnly bool
	ssoOIDCCookieOnly      bool
	ssoOAuth2CookieOnly    bool
	ssoSAMLCookieOnly      bool
}

// NewSelectedProfileSessionService freezes an explicit nonempty subset of
// verified-credential, OTP, magic-link and trusted-device admission. The owned
// reader must dispatch on the stored record's kind and enforce its complete current
// authority, never try readers until one accepts. cacheProfile binds all native
// owner/store configuration; the selected set is additionally authenticated in
// encrypted cache context. Selection is copied, order-independent, and grants
// no authority. Existing single-method constructors keep their closed semantics.
func NewSelectedProfileSessionService(reader SessionReader, config ServiceConfig, methods []AuthenticationKind, cacheProfile string) (*SessionService, error) {
	if len(methods) < 1 || len(methods) > 4 || !authorityKey(cacheProfile, 256) {
		return nil, ErrInvalidInput
	}
	var selected uint8
	for _, method := range methods {
		bit := sessionMethodBit(method)
		if bit == 0 || selected&bit != 0 {
			return nil, ErrInvalidInput
		}
		selected |= bit
	}
	s, err := NewSessionService(reader, config)
	if err != nil {
		return nil, err
	}
	s.methods, s.cacheProfile = selected, strings.Clone(cacheProfile)
	return s, nil
}

// NewOrganizationBearerProfileSessionService selects the same explicit method
// set as NewSelectedProfileSessionService, with organization-bearing records
// restricted to bearer transport and no cookie-bound CSRF state. Unselected
// records retain existing cookie/bearer behavior. The owned reader still checks
// every applicable current authority; this restriction grants no membership or
// permission and does not enable selection, issuance or browser replacement.
//
// The restriction is immutable and authenticated in encrypted-cache context.
// A permissive profile's cache cannot bypass it, and promotion cannot renew
// original freshness. Existing constructors remain unchanged. Construction
// performs no IO; dependencies remain borrowed with the usual concurrency rules.
func NewOrganizationBearerProfileSessionService(reader SessionReader, config ServiceConfig, methods []AuthenticationKind, cacheProfile string) (*SessionService, error) {
	s, err := NewSelectedProfileSessionService(reader, config, methods, cacheProfile)
	if err != nil {
		return nil, err
	}
	s.organizationBearerOnly = true
	return s, nil
}

// NewSSOOIDCCookieProfileSessionService selects enterprise OIDC sessions only
// on cookie transport with their issued CSRF state. Other organization-selected
// records remain bearer-only. Unselected records keep their existing transport
// behavior. The owned reader still must prove every current authority dimension;
// the cache is bound to this distinct policy and never renews original evidence.
func NewSSOOIDCCookieProfileSessionService(reader SessionReader, config ServiceConfig, methods []AuthenticationKind, cacheProfile string) (*SessionService, error) {
	return NewEnterpriseCookieProfileSessionService(reader, config, methods, cacheProfile, EnterpriseCookieSelection{OIDC: true})
}

// EnterpriseCookieSelection opts into exact issued enterprise cookie profiles
// independently. It does not select social OAuth or a current-authority reader.
type EnterpriseCookieSelection struct {
	OIDC   bool
	OAuth2 bool
}

// NewEnterpriseCookieProfileSessionService selects OIDC, OAuth2 or both on
// cookie transport only, with original session-bound CSRF state. Unselected
// enterprise methods deny; other organization-selected records retain the
// bearer-only rule. The reader must separately prove every current authority
// dimension. Cache custody binds the exact selection without renewing evidence.
func NewEnterpriseCookieProfileSessionService(reader SessionReader, config ServiceConfig, methods []AuthenticationKind, cacheProfile string, selected EnterpriseCookieSelection) (*SessionService, error) {
	return newEnterpriseCookieProfileSessionService(reader, config, methods, cacheProfile, selected, false)
}

// NewSSOSAMLCookieProfileSessionService selects original enterprise SAML
// sessions on cookie transport with their issued CSRF state. Select OIDC and
// OAuth2 independently with siblings; its zero value selects only SAML.
// The owned reader must prove current authority for each selected protocol.
// Cached admission is bound to this selection and retains its original expiry.
func NewSSOSAMLCookieProfileSessionService(reader SessionReader, config ServiceConfig, methods []AuthenticationKind, cacheProfile string, siblings EnterpriseCookieSelection) (*SessionService, error) {
	return newEnterpriseCookieProfileSessionService(reader, config, methods, cacheProfile, siblings, true)
}

func newEnterpriseCookieProfileSessionService(reader SessionReader, config ServiceConfig, methods []AuthenticationKind, cacheProfile string, selected EnterpriseCookieSelection, saml bool) (*SessionService, error) {
	if !selected.OIDC && !selected.OAuth2 && !saml {
		return nil, ErrInvalidInput
	}
	s, err := NewOrganizationBearerProfileSessionService(reader, config, methods, cacheProfile)
	if err != nil {
		return nil, err
	}
	if !s.admitsMethod(AuthenticationVerified) {
		return nil, ErrInvalidInput
	}
	s.ssoOIDCCookieOnly, s.ssoOAuth2CookieOnly = selected.OIDC, selected.OAuth2
	s.ssoSAMLCookieOnly = saml
	return s, nil
}

func (s *SessionService) admitsTransport(record Session, kind CredentialKind) bool {
	if !s.organizationBearerOnly {
		return true
	}
	spec, err := record.Bindings()
	if err != nil {
		return false
	}
	vector, err := spec.Authority.Bindings()
	if err != nil {
		return false
	}
	if (s.ssoOIDCCookieOnly || s.ssoOAuth2CookieOnly || s.ssoSAMLCookieOnly) && spec.Authentication.Kind == AuthenticationVerified {
		selectedCookie := vector.Organization.Present && kind == CredentialCookie && record.CSRFState().state != nil
		switch spec.Authentication.Proof.Method {
		case "sso-oidc":
			return s.ssoOIDCCookieOnly && selectedCookie
		case "sso-oauth2":
			return s.ssoOAuth2CookieOnly && selectedCookie
		case "sso-saml":
			return s.ssoSAMLCookieOnly && selectedCookie
		}
	}
	return !vector.Organization.Present || kind == CredentialBearer && record.CSRFState().state == nil
}

func sessionMethodBit(kind AuthenticationKind) uint8 {
	switch kind {
	case AuthenticationVerified:
		return 1
	case AuthenticationOTP:
		return 2
	case AuthenticationMagicLink:
		return 4
	case AuthenticationTrustedDevice:
		return 8
	default:
		return 0
	}
}

func (s *SessionService) admitsMethod(kind AuthenticationKind) bool {
	if kind == AuthenticationTrustedDevice {
		// Historical device reuse is selected explicitly; adding its method
		// must not broaden legacy reader-selected or single-method services.
		return s.methods&sessionMethodBit(kind) != 0
	}
	if kind == AuthenticationAnonymous {
		// Only the private validator behind AnonymousSessionService selects this
		// method. Legacy and mixed services must never return authenticated-user
		// results for anonymous credentials (identity/anonymous ownership contract).
		return s.method == AuthenticationAnonymous && s.methods == 0
	}
	bit := sessionMethodBit(kind)
	return bit != 0 && (s.method == 0 || s.method == kind) && (s.methods == 0 || s.methods&bit != 0)
}

// NewProfileSessionService additionally binds encrypted-cache admission to a
// stable, trusted reader profile identifier (1..256 visible ASCII bytes). The
// owner must distinguish all selected authority/store/method configuration that
// can change admission. The identifier is not authority itself; primary reads
// still enforce current owners. Changing it invalidates cached positives and
// refreshes from primary. Constructor inputs are copied without IO.
func NewProfileSessionService(reader SessionReader, config ServiceConfig, method AuthenticationKind, cacheProfile string) (*SessionService, error) {
	if !authorityKey(cacheProfile, 256) {
		return nil, ErrInvalidInput
	}
	s, err := NewMethodSessionService(reader, config, method)
	if err != nil {
		return nil, err
	}
	s.cacheProfile = strings.Clone(cacheProfile)
	return s, nil
}

// NewMethodSessionService freezes one explicit authentication method for primary
// and cached admission. Only verified-credential, OTP and magic-link methods are
// supported. This is an additional restriction on the trusted reader, not proof
// of issuance or an alternative to current authority. Other methods fail closed.
// Existing NewSessionService retains its reader-selected method composition.
func NewMethodSessionService(reader SessionReader, config ServiceConfig, method AuthenticationKind) (*SessionService, error) {
	if method != AuthenticationVerified && method != AuthenticationOTP && method != AuthenticationMagicLink {
		return nil, ErrInvalidInput
	}
	s, err := NewSessionService(reader, config)
	if err != nil {
		return nil, err
	}
	s.method = method
	return s, nil
}

// Configured reports immutable constructor validity without IO, clock calls or
// authentication. Nil/zero owners are false. This is not dependency health,
// readiness, authority or a lease; Get must still admit each credential.
// Valid immutable services may be inspected concurrently with Get.
func (s *SessionService) Configured() bool {
	return s != nil && !issuerNil(s.reader) && !issuerNil(s.config.Clock)
}

// NewSessionService freezes validation composition without IO. Use the owned
// primary adapter; structural Repository.Get/Lookup alone is not a SessionReader.
func NewSessionService(reader SessionReader, config ServiceConfig) (*SessionService, error) {
	if issuerNil(reader) || issuerNil(config.Clock) || config.Profile != StorageStatefulOpaque || !authorityKey(config.Audience, 256) || config.MaximumDuration < time.Millisecond || config.MaximumDuration > 5*time.Second || config.ClockUncertainty < time.Millisecond || config.ClockUncertainty > 5*time.Second || config.MaximumDuration+config.ClockUncertainty > 10*time.Second || len(config.LookupKeys) < 1 || len(config.LookupKeys) > 4 {
		return nil, ErrInvalidInput
	}
	for i, key := range config.LookupKeys {
		if key.state == nil {
			return nil, ErrInvalidInput
		}
		for _, previous := range config.LookupKeys[:i] {
			if previous.state.version == key.state.version {
				return nil, ErrInvalidInput
			}
		}
	}
	config.LookupKeys = append([]DigestKey(nil), config.LookupKeys...)
	config.Audience = strings.Clone(config.Audience)
	return &SessionService{reader: reader, config: config}, nil
}

// GetRequest selects one exact tenant and credential, never a user override.
// Zero is invalid. The caller must not mutate the request during a call.
type GetRequest struct {
	TenantID   identity.TenantID
	Credential Credential
}

// GetResult is historical session/refresh metadata plus private admission
// custody. Zero represents unauthenticated. Only Get establishes positive
// custody; constructing/mutating public fields cannot authenticate. Copies
// preserve the original exclusive validity and never renew it. ValidateAt with
// trusted time before each reuse; a stored Session or Authenticated flag alone
// cannot authorize. Never mutate a result concurrently with its consumer.
type GetResult struct {
	Authenticated     bool
	Session           Session
	NeedsRefresh      bool
	RefreshEligibleAt time.Time
	validity          *sessionAdmission
}

type sessionAdmission struct {
	owner                       *SessionService
	transport                   CredentialKind
	session                     Session
	refresh                     bool
	eligible, acceptedAt, until time.Time
}

// ValidUntil returns the original conservative exclusive acceptance deadline.
// Zero returns zero. This time alone cannot prove provenance or current access.
func (r GetResult) ValidUntil() time.Time {
	if r.validity == nil {
		return time.Time{}
	}
	return r.validity.until
}

// ValidateAt verifies original result custody, unchanged metadata and lifetime.
// now must be trusted current time, never client-selected or a cached timestamp.
// Backward time before the acceptance, the exact observation deadline and
// public-field substitution deny; both are judged on now's clock. The session
// itself is judged with Session.LifetimeAcross, because it may have been
// stamped on the database clock or another host. This is not a fresh primary
// read or an authorization decision and cannot renew a lease.
func (r GetResult) ValidateAt(now time.Time) error {
	p := r.validity
	if p == nil || !validTime(now) || !r.Authenticated || r.Session != p.session || r.NeedsRefresh != p.refresh || !r.RefreshEligibleAt.Equal(p.eligible) || now.Before(p.acceptedAt) || !now.Before(p.until) {
		return ErrUnauthenticated
	}
	if _, err := p.session.LifetimeAcross(now); err != nil {
		return ErrUnauthenticated
	}
	return nil
}

// Validate is ValidateAt on the clock of the service that produced r, the
// clock that took its acceptance and observation deadline. Use it when the
// caller's own trusted reading comes from another clock, such as database
// time, and judge the session against that reading with
// Session.LifetimeAcross. A zero result returns ErrUnauthenticated; a clock
// panic is an operational fault and returns ErrUnavailable.
func (r GetResult) Validate() error {
	now, err := r.acceptingNow()
	if err != nil {
		return err
	}
	return r.ValidateAt(now)
}

// acceptingNow reads the clock of the service that accepted r. A zero result
// returns ErrUnauthenticated and a clock panic ErrUnavailable.
func (r GetResult) acceptingNow() (now time.Time, err error) {
	defer func() {
		if recover() != nil {
			now, err = time.Time{}, ErrUnavailable
		}
	}()
	if r.validity == nil || r.validity.owner == nil {
		return time.Time{}, ErrUnauthenticated
	}
	return r.validity.owner.config.Clock.Now(), nil
}

// Get validates one credential without modifying session state. It sends only
// tenant-bound digests to the configured reader, requires active exact current
// authority and checks original lifetime, audience and source-read timestamps.
// Absent/denied/expired returns zero,nil without enumeration. Invalid input,
// missing authority infrastructure, clock/dependency panic and operational
// failure are redacted. Cancellation/deadline preserve identity classifications.
// No stale fallback, principal elevation, token reveal or refresh occurs.
func (s *SessionService) Get(ctx context.Context, request GetRequest) (out GetResult, err error) {
	return s.get(ctx, request, nil)
}

func (s *SessionService) get(ctx context.Context, request GetRequest, transferred *TransferredSessionService) (out GetResult, err error) {
	defer func() {
		if recover() != nil {
			out, err = GetResult{}, ErrUnavailable
		}
	}()
	if s == nil || s.reader == nil || ctx == nil || !authorityKey(string(request.TenantID), 128) || request.Credential.token.state == nil || (request.Credential.kind != CredentialCookie && request.Credential.kind != CredentialBearer) {
		return out, ErrInvalidInput
	}
	bounded, stop := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer stop()
	if bounded.Err() != nil {
		return out, sessionReadFailure(bounded)
	}
	before := s.config.Clock.Now()
	if !validTime(before) {
		return out, ErrUnavailable
	}
	lookup := SessionLookup{TenantID: request.TenantID, Digests: make([]TokenDigest, len(s.config.LookupKeys))}
	for i, key := range s.config.LookupKeys {
		if transferred == nil {
			lookup.Digests[i], err = request.Credential.token.Digest(key, string(request.TenantID))
		} else {
			lookup.Digests[i], err = request.Credential.token.DigestForTransfer(key, string(request.TenantID), transferred.target)
		}
		if err != nil {
			return GetResult{}, ErrInvalidInput
		}
	}
	// Preserve input identity even if the reader mutates its caller-owned slice.
	expected := append([]TokenDigest(nil), lookup.Digests...)
	var observed, source SessionObservation
	if transferred == nil {
		observed, err = s.reader.ObserveSession(bounded, lookup)
	} else {
		pair, readErr := transferred.reader.ObserveTransferredSession(bounded, TransferredSessionLookup{TenantID: lookup.TenantID, Digests: lookup.Digests, Target: transferred.target})
		observed, source, err = pair.Child, pair.Source, readErr
	}
	if bounded.Err() != nil {
		return GetResult{}, sessionReadFailure(bounded)
	}
	if err != nil {
		if errors.Is(err, ErrUnauthenticated) {
			return GetResult{}, nil
		}
		return GetResult{}, ErrUnavailable
	}
	now := s.config.Clock.Now()
	if bounded.Err() != nil {
		return GetResult{}, sessionReadFailure(bounded)
	}
	if !validTime(now) || now.Before(before) {
		return GetResult{}, ErrUnavailable
	}
	if !observed.Active {
		return GetResult{}, nil
	}
	spec, err := observed.Session.Bindings()
	if err != nil {
		return GetResult{}, ErrUnavailable
	}
	if spec.TenantID != request.TenantID || spec.Audience != s.config.Audience || !s.admitsMethod(spec.Authentication.Kind) || !s.admitsTransport(observed.Session, request.Credential.kind) {
		return GetResult{}, nil
	}
	matched := 0
	for _, digest := range expected {
		if digest.KeyVersion == spec.Lookup.KeyVersion {
			matched |= subtle.ConstantTimeCompare(digest.Sum[:], spec.Lookup.Sum[:])
		}
	}
	if matched != 1 {
		return GetResult{}, nil
	}
	if _, err := observed.Current.Bindings(); err != nil {
		return GetResult{}, ErrUnavailable
	}
	if spec.Authority.CompareCurrent(observed.Current) != nil {
		return GetResult{}, nil
	}
	start, until := observed.ReadStartedAt, observed.ValidUntil
	if !validSessionObservationWindow(start, until, now, s.config.ClockUncertainty) {
		return GetResult{}, ErrUnavailable
	}
	if transferred != nil {
		if !source.Active || ValidateTransferredSession(source.Session, observed.Session, transferred.target, now) != nil {
			return GetResult{}, nil
		}
		parent, _ := source.Session.Bindings() // The exact source and child projections were just validated.
		if _, err := source.Current.Bindings(); err != nil {
			return GetResult{}, ErrUnavailable
		}
		if parent.Authority.CompareCurrent(source.Current) != nil {
			return GetResult{}, nil
		}
		if !validSessionObservationWindow(source.ReadStartedAt, source.ValidUntil, now, s.config.ClockUncertainty) {
			return GetResult{}, ErrUnavailable
		}
		if source.ValidUntil.Before(until) {
			until = source.ValidUntil
		}
		if source.ReadStartedAt.Before(start) {
			start = source.ReadStartedAt
		}
		if ceiling := start.Add(20 * time.Second); ceiling.Before(until) {
			until = ceiling
		}
	}
	// The stored session may have been stamped on the database clock or on
	// another application host, either of which can lead this clock, so it
	// is judged with Session.LifetimeAcross; that refuses its expiry at the
	// judging instant. The observation window belongs to this clock and is
	// judged on now.
	lifetime, err := observed.Session.LifetimeAcross(now)
	if err != nil {
		return GetResult{}, nil
	}
	// Read delay and copying cannot start a new 20-second acceptance window.
	if cap := before.Add(20 * time.Second); cap.Before(until) {
		until = cap
	}
	until = until.Add(-s.config.ClockUncertainty)
	if !validTime(until) || !now.Before(until) {
		return GetResult{}, nil
	}
	if lifetime.ExpiresAt.Before(until) {
		until = lifetime.ExpiresAt
	}
	// This clock may read nanoseconds (Linux) while every consumer of the
	// deadline and the database are microsecond-exact; rounding down only
	// shortens the window.
	until = until.Truncate(time.Microsecond)
	if !now.Before(until) {
		return GetResult{}, nil
	}
	eligible := spec.LastActivityAt.Add(spec.Remember.refresh)
	if bounded.Err() != nil {
		return GetResult{}, sessionReadFailure(bounded)
	}
	out = GetResult{Authenticated: true, Session: observed.Session, NeedsRefresh: lifetime.RefreshDue, RefreshEligibleAt: eligible, validity: &sessionAdmission{owner: s, transport: request.Credential.kind, session: observed.Session, refresh: lifetime.RefreshDue, eligible: eligible, acceptedAt: now.UTC(), until: until.UTC()}}
	return out, nil
}

func validSessionObservationWindow(start, until, now time.Time, uncertainty time.Duration) bool {
	return validTime(start) && validTime(until) && until.After(start) && !until.After(start.Add(20*time.Second)) && !start.After(now.Add(uncertainty))
}

func sessionReadFailure(ctx context.Context) error {
	if errors.Is(ctx.Err(), context.Canceled) {
		return identity.CancelledError{}
	}
	return identity.DeadlineExceededError{}
}

// Format redacts credential custody for every diagnostic verb.
func (Credential) Format(s fmt.State, _ rune) { io.WriteString(s, "session.Credential(redacted)") }

// MarshalJSON rejects implicit credential encoding.
func (Credential) MarshalJSON() ([]byte, error) { return nil, ErrSecretSerialization }

// MarshalText rejects implicit credential text/map-key encoding.
func (Credential) MarshalText() ([]byte, error) { return nil, ErrSecretSerialization }

// Format redacts correlated lookup inputs.
func (SessionLookup) Format(s fmt.State, _ rune) {
	io.WriteString(s, "session.SessionLookup(redacted)")
}

// MarshalJSON rejects implicit lookup export.
func (SessionLookup) MarshalJSON() ([]byte, error) { return nil, ErrSecretSerialization }

// Format redacts authoritative observation metadata.
func (SessionObservation) Format(s fmt.State, _ rune) {
	io.WriteString(s, "session.SessionObservation(redacted)")
}

// MarshalJSON rejects implicit observation export.
func (SessionObservation) MarshalJSON() ([]byte, error) { return nil, ErrSecretSerialization }

// Format redacts runtime key/dependency configuration.
func (ServiceConfig) Format(s fmt.State, _ rune) {
	io.WriteString(s, "session.ServiceConfig(redacted)")
}

// MarshalJSON rejects implicit configuration export.
func (ServiceConfig) MarshalJSON() ([]byte, error) { return nil, ErrSecretSerialization }

// Format redacts runtime composition and keys.
func (SessionService) Format(s fmt.State, _ rune) {
	io.WriteString(s, "session.SessionService(redacted)")
}

// MarshalJSON rejects implicit runtime export.
func (SessionService) MarshalJSON() ([]byte, error) { return nil, ErrSecretSerialization }

// Format redacts credential-bearing input.
func (GetRequest) Format(s fmt.State, _ rune) { io.WriteString(s, "session.GetRequest(redacted)") }

// MarshalJSON rejects implicit request export.
func (GetRequest) MarshalJSON() ([]byte, error) { return nil, ErrSecretSerialization }

// Format redacts historical session and positive custody metadata.
func (GetResult) Format(s fmt.State, _ rune) { io.WriteString(s, "session.GetResult(redacted)") }

// MarshalJSON rejects implicit result export and loss of private admission.
func (GetResult) MarshalJSON() ([]byte, error) { return nil, ErrSecretSerialization }
