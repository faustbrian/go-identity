package session

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"strings"
	"time"

	authentication "github.com/faustbrian/go-authentication/v3"
)

const (
	transferProofLifetime = 3 * time.Minute
	transferSourceFresh   = 15 * time.Minute
)

// SessionTransferDelivery distinguishes response-only child handles from an
// explicitly selected target cookie profile. Zero is invalid. The response-only
// source preparer does not enable cookie issuance.
type SessionTransferDelivery uint8

const (
	// TransferResponseOnly selects a child handle in the response, not a cookie.
	TransferResponseOnly SessionTransferDelivery = iota + 1
	// TransferTargetCookie identifies separate, explicitly enabled cookie policy.
	TransferTargetCookie
)

// SessionTransferTarget freezes the exact configured HTTPS origin, audience and
// delivery choice. It is not a request Origin credential, policy authorization
// or an instruction to enable any route. Zero has no target.
type SessionTransferTarget struct {
	origin, audience string
	delivery         SessionTransferDelivery
}

// NewSessionTransferTarget accepts the exact configured origin without
// normalizing, following redirects or accepting URL paths or credentials.
// Compose it from trusted deployment configuration, never a request override.
func NewSessionTransferTarget(origin, audience string, delivery SessionTransferDelivery) (SessionTransferTarget, error) {
	if !strings.HasPrefix(origin, "https://") || !preAuthURL(origin, true) || !authorityKey(audience, 256) ||
		(delivery != TransferResponseOnly && delivery != TransferTargetCookie) {
		return SessionTransferTarget{}, ErrInvalidInput
	}
	return SessionTransferTarget{origin: strings.Clone(origin), audience: strings.Clone(audience), delivery: delivery}, nil
}

// Origin returns the unchanged configured origin. Zero returns the empty string.
func (t SessionTransferTarget) Origin() string { return t.origin }

// Audience returns the unchanged configured audience. Zero returns empty.
func (t SessionTransferTarget) Audience() string { return t.audience }

// Delivery returns the exact configured choice. Zero returns zero.
func (t SessionTransferTarget) Delivery() SessionTransferDelivery { return t.delivery }

// DigestForTransfer is the lookup for a newly issued transfer child, not for
// its source session. A distinct HMAC-SHA-256 domain binds the key version,
// tenant, target origin, audience and delivery mode before the child bytes. The
// ordinary Digest cannot acquire that child, including through cache lookup.
// Only the target-specific reader may use this result, and it must still check
// the original source and current child under the primary authority boundary.
// No token is revealed, issued or consumed by this method.
func (t Token) DigestForTransfer(key DigestKey, tenant string, target SessionTransferTarget) (TokenDigest, error) {
	if t.state == nil {
		return TokenDigest{}, ErrInvalidToken
	}
	if key.state == nil || !authorityKey(tenant, 128) || target.delivery == 0 {
		return TokenDigest{}, ErrInvalidDigest
	}
	var token [64]byte
	n, err := base64.RawURLEncoding.Decode(token[:], []byte(t.state.wire))
	if err != nil || n < 32 {
		return TokenDigest{}, ErrInvalidToken
	}
	h := hmac.New(sha256.New, key.state.material[:key.state.size])
	h.Write([]byte("golib-session-transfer-lookup-v1\x00"))
	var field [4]byte
	binary.BigEndian.PutUint32(field[:], key.state.version)
	h.Write(field[:])
	for _, value := range []string{tenant, target.origin, target.audience} {
		binary.BigEndian.PutUint16(field[:2], uint16(len(value)))
		h.Write(field[:2])
		h.Write([]byte(value))
	}
	h.Write([]byte{byte(target.delivery), byte(n)})
	h.Write(token[:n])
	digest := TokenDigest{KeyVersion: key.state.version}
	h.Sum(digest.Sum[:0])
	return digest, nil
}

// SessionTransferSourceSpec exposes the original source to its native owner.
// IssuedAt and ExpiresAt bound the new one-use proof in whole UTC seconds.
// They do not replace the earlier authoritative-read deadline. No proof, child
// or permission to write is present in this projection.
type SessionTransferSourceSpec struct {
	Session             Session
	Target              SessionTransferTarget
	IssuedAt, ExpiresAt time.Time
}

// SessionTransferSource retains the original primary admission and the bounded
// issuance parameters. Copies do not renew source authority. Zero is invalid.
type SessionTransferSource struct{ state *sessionTransferSourceState }

type sessionTransferSourceState struct {
	spec   SessionTransferSourceSpec
	source GetResult
}

// PrepareTransferSource selects a currently admitted ordinary browser password
// session with original authentication less than 15 minutes old. This first
// profile supports one configured target in the same audience, response-only;
// organization, continued credential, and factor profiles are not selected.
// The proof ceiling is the earliest of source expiry, authentication freshness,
// and three minutes. The caller must enforce exact Origin/CSRF, reject
// impersonation, and repeat authoritative validation in the protected work.
// This method does no I/O, signs nothing and grants no transfer authority.
func (s *SessionService) PrepareTransferSource(caller GetResult, target SessionTransferTarget) (out SessionTransferSource, err error) {
	defer func() {
		if recover() != nil {
			out, err = SessionTransferSource{}, ErrUnavailable
		}
	}()
	if !s.Configured() {
		return out, ErrInvalidInput
	}
	if target.delivery != TransferResponseOnly || target.audience != s.config.Audience || caller.validity == nil ||
		caller.validity.owner != s || caller.validity.transport != CredentialCookie {
		return out, ErrUnauthenticated
	}
	now := s.config.Clock.Now()
	if !validTime(now.UTC()) || now.Unix() <= 0 {
		return out, ErrUnavailable
	}
	if caller.ValidateAt(now) != nil {
		return out, ErrUnauthenticated
	}
	deadline, err := transferSourceDeadline(caller.Session, target, now)
	if err != nil {
		return out, err
	}
	issued := now.UTC().Truncate(time.Second)
	expires := issued.Add(transferProofLifetime)
	if deadline.Before(expires) {
		expires = deadline.UTC().Truncate(time.Second)
	}
	if !now.Before(expires) {
		return out, ErrUnauthenticated
	}
	return SessionTransferSource{&sessionTransferSourceState{
		spec: SessionTransferSourceSpec{Session: caller.Session, Target: target, IssuedAt: issued, ExpiresAt: expires}, source: caller,
	}}, nil
}

func transferSourceRecord(source Session, target SessionTransferTarget) (SessionSpec, AuthoritySnapshotSpec, error) {
	r, err := source.Bindings()
	if err != nil || target.delivery != TransferResponseOnly || target.audience != r.Audience {
		return SessionSpec{}, AuthoritySnapshotSpec{}, ErrUnauthenticated
	}
	a, err := r.Authority.Bindings()
	_, continued := source.CredentialContinuation()
	m := r.Authentication
	if err != nil || a.Organization.Present || a.Passkey.Present || a.Factor.Present || continued ||
		m.Kind != AuthenticationVerified || m.Proof.Method != "password" || m.Proof.Purpose != "session-issue" || m.Proof.Assurance != authentication.AssuranceSingleFactor {
		return SessionSpec{}, AuthoritySnapshotSpec{}, ErrUnauthenticated
	}
	return r, a, nil
}

func transferSourceDeadline(source Session, target SessionTransferTarget, now time.Time) (time.Time, error) {
	r, _, err := transferSourceRecord(source, target)
	if err != nil {
		return time.Time{}, err
	}
	at, err := source.DeadlineInstant(now)
	if err != nil {
		return time.Time{}, ErrUnauthenticated
	}
	lifetime, err := source.Lifetime(at)
	if err != nil || !lifetime.Fresh {
		return time.Time{}, ErrUnauthenticated
	}
	freshUntil := r.Authentication.Proof.IssuedAt.Add(min(transferSourceFresh, r.Remember.fresh))
	if !at.Before(freshUntil) {
		return time.Time{}, ErrUnauthenticated
	}
	if lifetime.ExpiresAt.Before(freshUntil) {
		return lifetime.ExpiresAt, nil
	}
	return freshUntil, nil
}

// Bindings returns an immutable original issuance projection, not a lease.
func (s SessionTransferSource) Bindings() (SessionTransferSourceSpec, error) {
	if s.state == nil {
		return SessionTransferSourceSpec{}, ErrUnauthenticated
	}
	return s.state.spec, nil
}

// ValidateAt denies after the original custody or proof ceiling expires. Use
// trusted current time. This does not read or reestablish current authority.
func (s SessionTransferSource) ValidateAt(now time.Time) error {
	if s.state == nil || now.Before(s.state.spec.IssuedAt) || !now.Before(s.state.spec.ExpiresAt) || s.state.source.ValidateAt(now) != nil {
		return ErrUnauthenticated
	}
	return nil
}

// Validate is ValidateAt on the clock of the service that prepared s, which
// took both the source admission and the preparation window. Judge the source
// session against another clock's reading with Session.LifetimeAcross. A zero
// source returns ErrUnauthenticated and a clock panic ErrUnavailable.
func (s SessionTransferSource) Validate() error {
	if s.state == nil {
		return ErrUnauthenticated
	}
	now, err := s.state.source.acceptingNow()
	if err != nil {
		return err
	}
	return s.ValidateAt(now)
}

// Format does not expose session or target correlation values.
func (SessionTransferSource) Format(f fmt.State, _ rune) {
	io.WriteString(f, "session.SessionTransferSource(redacted)")
}

// MarshalJSON refuses implicit serialization of the original source custody.
func (SessionTransferSource) MarshalJSON() ([]byte, error) { return nil, ErrSecretSerialization }

// MarshalText refuses implicit text/map-key serialization of source custody.
func (SessionTransferSource) MarshalText() ([]byte, error) { return nil, ErrSecretSerialization }
