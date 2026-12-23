package session

import (
	"fmt"
	"io"
	"strings"
	"sync/atomic"
	"time"

	authentication "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
)

// BearerIssuanceCapabilityPurpose separates this one-use authorization from
// password signin, session transfer and OAuth grants. The native owner must use
// this exact capability purpose together with its own issuer/resource/action
// bindings and reserve/apply/finalize it in the sole authoritative command.
const BearerIssuanceCapabilityPurpose = "identity.session.bearer-issue"

const (
	// REFERENCE_CONFIGURATION.md struct:ref.session.bearer_issuance requires a
	// 60-second one-use authorization, not direct issuance from authentication.
	bearerContinuationLifetime = time.Minute
	// REFERENCE_CONFIGURATION.md session.fresh_for limits sensitive operations
	// to 15 minutes even when normal session freshness is configured longer.
	bearerSourceFresh = 15 * time.Minute
)

// BearerTransport selects the exact authorized reveal shape, never credential
// input or an OAuth access-token profile. Zero and unknown values are invalid.
type BearerTransport string

const (
	// BearerTransportBody selects the no-store JSON access_token response.
	BearerTransportBody BearerTransport = "body"
	// BearerTransportResponseHeader selects the exact no-store session headers.
	BearerTransportResponseHeader BearerTransport = "response-header"
)

// BearerIssuanceTarget freezes one trusted configured HTTPS origin, audience
// and reveal transport. It grants no authorization and enables no route. Zero
// is invalid; copies retain the exact bytes without normalization.
type BearerIssuanceTarget struct {
	origin, audience string
	transport        BearerTransport
}

// NewBearerIssuanceTarget accepts only an exact HTTPS origin without userinfo,
// paths, query or fragment, a bounded visible-ASCII audience and one supported
// transport. Configure it from deployment policy, never untrusted request data.
// Construction performs no I/O, signing, token creation or authorization.
func NewBearerIssuanceTarget(origin, audience string, transport BearerTransport) (BearerIssuanceTarget, error) {
	if !strings.HasPrefix(origin, "https://") || !preAuthURL(origin, true) || !authorityKey(audience, 256) || !validBearerTransport(transport) {
		return BearerIssuanceTarget{}, ErrInvalidInput
	}
	return BearerIssuanceTarget{origin: strings.Clone(origin), audience: strings.Clone(audience), transport: transport}, nil
}

// Origin returns the unchanged trusted origin, or empty for zero.
func (t BearerIssuanceTarget) Origin() string { return t.origin }

// Audience returns the unchanged configured audience, or empty for zero.
func (t BearerIssuanceTarget) Audience() string { return t.audience }

// Transport returns the configured reveal transport, or empty for zero.
func (t BearerIssuanceTarget) Transport() BearerTransport { return t.transport }

func validBearerTransport(t BearerTransport) bool {
	return t == BearerTransportBody || t == BearerTransportResponseHeader
}

// BearerAuthorizeKey owns one operation-bounded client retry key through the
// existing root custody contract. Zero is invalid. Copies retain the same root
// owner; the key is not command identity, authorization or a replay authority.
type BearerAuthorizeKey struct{ key identity.IdempotencyKey }

// NewBearerAuthorizeKey accepts exactly 16..128 bytes before copying and reuses
// identity.NewIdempotencyKey's HTTP-token alphabet and opaque custody. Go and
// HTTP callers use this same admission without a raw getter or normalization.
func NewBearerAuthorizeKey(raw []byte) (BearerAuthorizeKey, error) {
	if len(raw) < 16 || len(raw) > 128 {
		return BearerAuthorizeKey{}, ErrInvalidInput
	}
	key, err := identity.NewIdempotencyKey(raw)
	if err != nil {
		return BearerAuthorizeKey{}, ErrInvalidInput
	}
	return BearerAuthorizeKey{key: key}, nil
}

// BearerAuthorizeRequest contains bounded authorization intent, not proof.
// SessionID and SessionVersion must match the admitted browser source. Lifetime
// is explicitly positive, 1s..15m; zero has no implicit default. IdempotencyKey
// retains a bounded opaque client retry key, not an internal command ID.
// The native owner resolves the
// original command independently after current authorization.
// The trusted target separately authorizes exact audience/origin/transport.
// Callers must not mutate a request concurrently with its use.
type BearerAuthorizeRequest struct {
	SessionID      string
	SessionVersion SessionVersion
	Audience       string
	Origin         string
	Lifetime       time.Duration
	Transport      BearerTransport
	IdempotencyKey BearerAuthorizeKey
}

// Validate checks bounded intent and exact trusted target equality only. It
// does not authenticate, authorize, establish CSRF or certify non-impersonation.
func (r BearerAuthorizeRequest) Validate(target BearerIssuanceTarget) error {
	_, err := r.validate(target)
	return err
}

func (r BearerAuthorizeRequest) validate(target BearerIssuanceTarget) (identity.IdempotencyKey, error) {
	if !authorityKey(r.SessionID, 128) || r.SessionVersion == 0 || target.transport == "" ||
		r.Audience != target.audience || r.Origin != target.origin || r.Transport != target.transport ||
		r.Lifetime < time.Second || r.Lifetime > 15*time.Minute || r.IdempotencyKey.key == (identity.IdempotencyKey{}) {
		return identity.IdempotencyKey{}, ErrInvalidInput
	}
	return r.IdempotencyKey.key, nil
}

// BearerContinuation owns already-possessed bounded secret ASCII bytes. Zero
// is invalid; copies share one atomic Reveal permission. Parsing or revealing
// never verifies purpose, signature, authority, expiry or one-use state. Only
// the native capability owner can establish those inside the protected command.
type BearerContinuation struct{ state *bearerContinuationState }

type bearerContinuationState struct {
	// Like identity.IdempotencyKey, closure custody keeps diagnostic reflection
	// through private application wrappers from traversing printable raw bytes.
	wire     func() string
	revealed atomic.Bool
}

// ParseBearerContinuation copies 32..4096 visible ASCII bytes before any
// capability decoding. This creates custody only, not a new continuation or a
// cryptographic/replay engine. A caller possessing bytes can parse them again;
// the native reservation/finalization owner, not Reveal, enforces one use.
func ParseBearerContinuation(wire string) (BearerContinuation, error) {
	if len(wire) < 32 || !authorityKey(wire, 4096) {
		return BearerContinuation{}, ErrInvalidInput
	}
	owned := strings.Clone(wire)
	return BearerContinuation{&bearerContinuationState{wire: func() string { return owned }}}, nil
}

// Reveal explicitly releases possessed bytes once across copies. A lost
// delivery does not reset custody. Native verification may use this explicit
// extraction but must never log or persist raw bytes; extraction proves nothing
// about capability acceptance or commitment. Automatic serialization denies.
func (c BearerContinuation) Reveal() (string, error) {
	if c.state == nil {
		return "", ErrInvalidInput
	}
	if !c.state.revealed.CompareAndSwap(false, true) {
		return "", ErrTokenAlreadyRevealed
	}
	return c.state.wire(), nil
}

// BearerAuthorizeResult is the owned authorize operation's delivery envelope.
// Continuation is reveal-once custody, never a session bearer. The native owner
// may populate it only after committed authorization, with expiry no later than
// the prepared source ceiling. Unknown/denied outcomes must return zero. HTTP
// adds the fixed issue path and no-store policy; no implicit encoding is allowed.
// Structural construction of this envelope does not prove a durable commit.
type BearerAuthorizeResult struct {
	Continuation BearerContinuation
	ExpiresAt    time.Time
}

// BearerIssueRequest contains exactly one possessed continuation and the exact
// effective origin from trusted transport. It has no audience, lifetime or
// transport override. HTTP must ignore ambient cookies and reject Authorization
// before invoking the owner. Callers must not mutate it during use.
type BearerIssueRequest struct {
	Continuation BearerContinuation
	Origin       string
}

// Validate admits bounded structural input only. The native capability owner
// must verify the exact bound origin and all original authorization bindings.
// This does not reveal/consume custody or perform cryptography or I/O.
func (r BearerIssueRequest) Validate() error {
	if r.Continuation.state == nil || !strings.HasPrefix(r.Origin, "https://") || !preAuthURL(r.Origin, true) {
		return ErrInvalidInput
	}
	return nil
}

// BearerIssueResult is the committed issue operation's reveal-once envelope.
// The native owner alone supplies the original bounded expiry, NoStore=true
// and authorized transport after atomic reserve/apply/finalize. Denied, expired,
// replayed, unknown or otherwise uncommitted results must contain no Bearer.
// This is not an issuer or evidence that a command committed; constructing it
// does not create a token. HTTP must explicitly reveal only a committed result.
type BearerIssueResult struct {
	Bearer    BearerIssueToken
	ExpiresAt time.Time
	NoStore   bool
	Transport BearerTransport
}

// BearerIssueToken borrows an original session Token through opaque closure
// custody. Zero is invalid. Copies delegate to the original token's one atomic
// Reveal permission; this adapter neither copies nor generates bearer bytes.
// Native commitment and bound response policy remain independently required.
type BearerIssueToken struct{ state *bearerIssueTokenState }

type bearerIssueTokenState struct{ token func() Token }

// NewBearerIssueToken retains a valid original Token without extracting bytes,
// renewing custody or proving commitment. The native owner may return this
// envelope only after its authoritative command commits. Unknown outcomes must
// return zero. Existing Token state and its reveal-once behavior are unchanged.
func NewBearerIssueToken(token Token) (BearerIssueToken, error) {
	if token.state == nil {
		return BearerIssueToken{}, ErrInvalidToken
	}
	return BearerIssueToken{&bearerIssueTokenState{token: func() Token { return token }}}, nil
}

// Reveal delegates exactly to the borrowed original Token's delivery permission.
// HTTP must call it only for the committed native result and authorized transport.
func (b BearerIssueToken) Reveal() (string, error) {
	if b.state == nil {
		return "", ErrInvalidToken
	}
	return b.state.token().Reveal()
}

// BearerIssuanceSourceSpec is an immutable structural native-owner projection.
// Session retains its complete original authority vector and authentication.
// RequestKey retains the redacted client retry key separately from command
// identity. The native owner resolves and binds the actual original command ID
// after its authorization decision/version; preparation assigns no command.
// ExpiresAt caps the one-use continuation. BearerExpiresAt
// caps the eventual bearer from this preparation time, never from a later issue
// retry. Lifetime retains the requested upper bound; source expiry may shorten
// it. Neither deadline renews the original primary-read acceptance window.
type BearerIssuanceSourceSpec struct {
	Session             Session
	Target              BearerIssuanceTarget
	RequestKey          identity.IdempotencyKey
	Lifetime            time.Duration
	IssuedAt, ExpiresAt time.Time
	BearerExpiresAt     time.Time
}

// BearerIssuanceSource retains original owner-bound admission and bounded
// intent only. It is not grant authority, a signed capability, an issued bearer
// or a continuation. Copies cannot renew the source; zero is invalid.
type BearerIssuanceSource struct{ state *bearerIssuanceSourceState }

type bearerIssuanceSourceState struct {
	spec   BearerIssuanceSourceSpec
	source GetResult
}

// PrepareBearerIssuanceSource selects the initial ordinary password browser
// profile with original authentication less than 15 minutes old. Organization,
// factor, passkey, continued-password and other methods are unselected here,
// not waived from the complete platform. This does no I/O, cryptography, token
// creation, signing, authorization or capability consumption. It cannot certify
// non-impersonation, cookie possession or CSRF from a structural record.
//
// The native Work must independently verify original cookie/CSRF possession,
// genuine non-impersonated source, every current authority and an exact
// session:bearer-issue decision/version before authorizing, then independently
// recheck the original bindings at issue. Reserve/apply/finalize and bearer
// creation belong to one authoritative issue command with the distinct purpose
// above. Preparation itself never returns that authority or a usable credential.
func (s *SessionService) PrepareBearerIssuanceSource(caller GetResult, target BearerIssuanceTarget, request BearerAuthorizeRequest) (out BearerIssuanceSource, err error) {
	defer func() {
		if recover() != nil {
			out, err = BearerIssuanceSource{}, ErrUnavailable
		}
	}()
	if !s.Configured() {
		return out, ErrInvalidInput
	}
	requestKey, err := request.validate(target)
	if err != nil {
		return out, err
	}
	if target.audience != s.config.Audience || caller.validity == nil || caller.validity.owner != s || caller.validity.transport != CredentialCookie {
		return out, ErrUnauthenticated
	}
	now := s.config.Clock.Now()
	if !validTime(now.UTC()) || now.Unix() <= 0 {
		return out, ErrUnavailable
	}
	if caller.ValidateAt(now) != nil {
		return out, ErrUnauthenticated
	}
	record, err := caller.Session.Bindings()
	if err != nil || record.SessionID != request.SessionID || record.Version != uint64(request.SessionVersion) {
		return out, ErrUnauthenticated
	}
	deadline, sourceExpiry, err := bearerIssuanceSourceDeadline(caller.Session, now)
	if err != nil {
		return out, err
	}
	issued := now.UTC().Truncate(time.Second)
	expires := bearerEarlierTime(issued.Add(bearerContinuationLifetime), deadline).UTC().Truncate(time.Second)
	bearerExpires := bearerEarlierTime(issued.Add(request.Lifetime), sourceExpiry).UTC().Truncate(time.Second)
	if !now.Before(expires) || !now.Before(bearerExpires) {
		return out, ErrUnauthenticated
	}
	return BearerIssuanceSource{&bearerIssuanceSourceState{
		spec:   BearerIssuanceSourceSpec{Session: caller.Session, Target: target, RequestKey: requestKey, Lifetime: request.Lifetime, IssuedAt: issued, ExpiresAt: expires, BearerExpiresAt: bearerExpires},
		source: caller,
	}}, nil
}

func bearerIssuanceSourceDeadline(source Session, now time.Time) (time.Time, time.Time, error) {
	r, err := source.Bindings()
	if err != nil {
		return time.Time{}, time.Time{}, ErrUnauthenticated
	}
	a, err := r.Authority.Bindings()
	_, continued := source.CredentialContinuation()
	m := r.Authentication
	if err != nil || a.Organization.Present || a.Passkey.Present || a.Factor.Present || continued ||
		m.Kind != AuthenticationVerified || m.Proof.Method != "password" || m.Proof.Purpose != "session-issue" || m.Proof.Assurance != authentication.AssuranceSingleFactor {
		return time.Time{}, time.Time{}, ErrUnauthenticated
	}
	at, err := source.DeadlineInstant(now)
	if err != nil {
		return time.Time{}, time.Time{}, ErrUnauthenticated
	}
	lifetime, err := source.Lifetime(at)
	if err != nil || !lifetime.Fresh {
		return time.Time{}, time.Time{}, ErrUnauthenticated
	}
	freshUntil := m.Proof.IssuedAt.Add(min(bearerSourceFresh, r.Remember.fresh))
	if !at.Before(freshUntil) {
		return time.Time{}, time.Time{}, ErrUnauthenticated
	}
	return bearerEarlierTime(freshUntil, lifetime.ExpiresAt), lifetime.ExpiresAt, nil
}

func bearerEarlierTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// Bindings returns the immutable original structural projection, not permission
// to authorize or issue. A native owner must preserve every original binding.
func (s BearerIssuanceSource) Bindings() (BearerIssuanceSourceSpec, error) {
	if s.state == nil {
		return BearerIssuanceSourceSpec{}, ErrUnauthenticated
	}
	return s.state.spec, nil
}

// ValidateAt preserves the original primary admission and exclusive preparation
// deadline. Use trusted current time. This does not re-read current authority,
// grant authorization or validate a signed/one-use continuation.
func (s BearerIssuanceSource) ValidateAt(now time.Time) error {
	if s.state == nil || now.Before(s.state.spec.IssuedAt) || !now.Before(s.state.spec.ExpiresAt) || s.state.source.ValidateAt(now) != nil {
		return ErrUnauthenticated
	}
	return nil
}

// Validate is ValidateAt on the clock of the service that prepared s, which
// took both the source admission and the preparation window. Judge the source
// session against another clock's reading with Session.LifetimeAcross. A zero
// source returns ErrUnauthenticated and a clock panic ErrUnavailable.
func (s BearerIssuanceSource) Validate() error {
	if s.state == nil {
		return ErrUnauthenticated
	}
	now, err := s.state.source.acceptingNow()
	if err != nil {
		return err
	}
	return s.ValidateAt(now)
}

func (BearerContinuation) Format(f fmt.State, _ rune) {
	io.WriteString(f, "session.BearerContinuation(redacted)")
}
func (BearerContinuation) MarshalJSON() ([]byte, error) { return nil, ErrSecretSerialization }
func (BearerContinuation) MarshalText() ([]byte, error) { return nil, ErrSecretSerialization }
func (BearerAuthorizeKey) Format(f fmt.State, _ rune) {
	io.WriteString(f, "session.BearerAuthorizeKey(redacted)")
}
func (BearerAuthorizeKey) MarshalJSON() ([]byte, error) { return nil, ErrSecretSerialization }
func (BearerAuthorizeKey) MarshalText() ([]byte, error) { return nil, ErrSecretSerialization }
func (BearerIssueToken) Format(f fmt.State, _ rune) {
	io.WriteString(f, "session.BearerIssueToken(redacted)")
}
func (BearerIssueToken) MarshalJSON() ([]byte, error) { return nil, ErrSecretSerialization }
func (BearerIssueToken) MarshalText() ([]byte, error) { return nil, ErrSecretSerialization }
func (BearerAuthorizeRequest) Format(f fmt.State, _ rune) {
	io.WriteString(f, "session.BearerAuthorizeRequest(redacted)")
}
func (BearerAuthorizeRequest) MarshalJSON() ([]byte, error) { return nil, ErrSecretSerialization }
func (BearerAuthorizeRequest) MarshalText() ([]byte, error) { return nil, ErrSecretSerialization }
func (BearerAuthorizeResult) Format(f fmt.State, _ rune) {
	io.WriteString(f, "session.BearerAuthorizeResult(redacted)")
}
func (BearerAuthorizeResult) MarshalJSON() ([]byte, error) { return nil, ErrSecretSerialization }
func (BearerAuthorizeResult) MarshalText() ([]byte, error) { return nil, ErrSecretSerialization }
func (BearerIssueRequest) Format(f fmt.State, _ rune) {
	io.WriteString(f, "session.BearerIssueRequest(redacted)")
}
func (BearerIssueRequest) MarshalJSON() ([]byte, error) { return nil, ErrSecretSerialization }
func (BearerIssueRequest) MarshalText() ([]byte, error) { return nil, ErrSecretSerialization }
func (BearerIssueResult) Format(f fmt.State, _ rune) {
	io.WriteString(f, "session.BearerIssueResult(redacted)")
}
func (BearerIssueResult) MarshalJSON() ([]byte, error) { return nil, ErrSecretSerialization }
func (BearerIssueResult) MarshalText() ([]byte, error) { return nil, ErrSecretSerialization }
func (BearerIssuanceSourceSpec) Format(f fmt.State, _ rune) {
	io.WriteString(f, "session.BearerIssuanceSourceSpec(redacted)")
}
func (BearerIssuanceSourceSpec) MarshalJSON() ([]byte, error) { return nil, ErrSecretSerialization }
func (BearerIssuanceSourceSpec) MarshalText() ([]byte, error) { return nil, ErrSecretSerialization }
func (BearerIssuanceSource) Format(f fmt.State, _ rune) {
	io.WriteString(f, "session.BearerIssuanceSource(redacted)")
}
func (BearerIssuanceSource) MarshalJSON() ([]byte, error) { return nil, ErrSecretSerialization }
func (BearerIssuanceSource) MarshalText() ([]byte, error) { return nil, ErrSecretSerialization }
