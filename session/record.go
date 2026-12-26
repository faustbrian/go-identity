package session

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	authentication "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
)

// ErrInvalidSession rejects malformed records without disclosing scope data.
var ErrInvalidSession = errors.New("session: invalid record")

// AuthenticationKind distinguishes completed authentication metadata from
// explicitly unprivileged anonymous state. Zero and unknown values are invalid.
type AuthenticationKind uint8

const (
	// AuthenticationVerified selects completed-authentication metadata only;
	// the discriminator itself proves no authentication.
	AuthenticationVerified AuthenticationKind = iota + 1
	// AuthenticationAnonymous selects explicitly unprivileged anonymous state.
	AuthenticationAnonymous
	// AuthenticationOTP selects explicit historical OTP provenance, never a
	// fabricated persistent credential or an authority-issued proof.
	AuthenticationOTP
	// AuthenticationMagicLink selects original email-grant possession metadata,
	// never a fabricated persistent credential or opaque authentication proof.
	AuthenticationMagicLink
	// AuthenticationTrustedDevice selects historical password and device
	// provenance without treating the device as a freshly verified factor.
	AuthenticationTrustedDevice
)

// AuthenticationMetadata preserves original authentication and credential
// linkage for trusted storage. Proof is authentication's caller-owned projection,
// NOT an authority-issued proof. Kind cannot certify successful authentication.
// Verified records require ProofVersion and a credential ID/version. Anonymous
// records require AnonymousAt and every verified field zero; they confer no
// authenticated assurance. The session issuer must independently validate final
// authority-issued proof, every applicable factor/passkey and live authority.
// CredentialVersion is the exact authenticating credential's version; it is not
// a substitute for the snapshot's aggregate credential invalidation dimension.
type AuthenticationMetadata struct {
	Kind              AuthenticationKind
	Proof             authentication.Proof
	ProofVersion      uint64
	CredentialID      string
	CredentialVersion uint64
	AnonymousAt       time.Time
}

// SessionSpec is the original bounded base projection with no raw token.
// Synchronizer and OTP metadata are separately projected by Session.CSRFState
// and Session.OTPAuthentication to preserve this public struct's shape. Magic-link
// primary, MFA and trusted-device provenance use separate structural projections.
// Complete storage must persist every applicable projection.
// Remember must already be resolved; Authority is the sole complete vector.
// Session/family versions must equal that vector's corresponding versions.
// IDs are canonical 1..128 visible ASCII bytes, Audience at most256. Constructors
// do not normalize IDs or derive authority scope keys. The owner must derive
// those keys from these exact IDs and verify them against primary records.
// Times preserve original issuance, accepted activity and authentication. A
// completed proof may precede issuance; issuance must not renew its freshness.
// Reconstruction is not authentication, an active-state check or durable proof.
type SessionSpec struct {
	SessionID, FamilyID      string
	TenantID                 identity.TenantID
	UserID                   identity.UserID
	Audience                 string
	Version, FamilyVersion   uint64
	Remember                 RememberPolicy
	Authority                AuthoritySnapshot
	Lookup                   TokenDigest
	Authentication           AuthenticationMetadata
	IssuedAt, LastActivityAt time.Time
}

// Session owns immutable structural session state, safe to copy concurrently.
// Zero is invalid. NewSession reconstructs trusted storage projections; it does
// not issue a session. An attacker can construct structurally valid projections,
// so neither this value nor Lifetime authorizes credential acceptance. Primary
// adapters own active status, exact scope derivation, proof validation and live
// authority comparisons, including original bounded validity evidence.
type Session struct{ state *sessionState }
type sessionState struct {
	spec         SessionSpec
	csrf         CSRFState
	otp          OTPAuthentication
	magicLink    MagicLinkAuthentication
	mfa          MFAAuthentication
	device       TrustedDeviceAuthentication
	continuation *CredentialContinuationSpec
}

// NewSession validates and freezes a complete record without IO or callbacks.
// Authentication proof expiry is historical metadata here; admission uses the
// issue command's separate temporal check. It rejects activity outside original
// absolute lifetime and mismatched record/family versions, returning only the
// redacted ErrInvalidSession. No token is created, revealed or persisted.
func NewSession(s SessionSpec) (Session, error) {
	return newSession(s, OTPAuthentication{})
}

func newSession(s SessionSpec, otp OTPAuthentication) (Session, error) {
	return newSessionWithProvenance(s, otp, MagicLinkAuthentication{})
}

func newSessionWithProvenance(s SessionSpec, otp OTPAuthentication, magicLink MagicLinkAuthentication) (Session, error) {
	return newSessionWithMFA(s, otp, magicLink, MFAAuthentication{})
}

func newSessionWithMFA(s SessionSpec, otp OTPAuthentication, magicLink MagicLinkAuthentication, factor MFAAuthentication) (Session, error) {
	return newSessionWithAuthentication(s, otp, magicLink, factor, TrustedDeviceAuthentication{})
}

func newSessionWithAuthentication(s SessionSpec, otp OTPAuthentication, magicLink MagicLinkAuthentication, factor MFAAuthentication, device TrustedDeviceAuthentication) (Session, error) {
	if !authorityKey(s.SessionID, 128) || !authorityKey(s.FamilyID, 128) || !authorityKey(string(s.TenantID), 128) || !authorityKey(string(s.UserID), 128) || !authorityKey(s.Audience, 256) || s.Version == 0 || s.FamilyVersion == 0 || s.Lookup.KeyVersion == 0 || s.Lookup.Sum == ([32]byte{}) {
		return Session{}, ErrInvalidSession
	}
	a, err := s.Authority.Bindings()
	if err != nil || a.Session.Version != s.Version || a.SessionFamily.Version != s.FamilyVersion {
		return Session{}, ErrInvalidSession
	}
	if s.Authentication.Kind != AuthenticationOTP && otp.state != nil {
		return Session{}, ErrInvalidSession
	}
	if s.Authentication.Kind != AuthenticationMagicLink && magicLink.state != nil {
		return Session{}, ErrInvalidSession
	}
	if (s.Authentication.Kind == AuthenticationTrustedDevice) != (device.state != nil) ||
		(device.state != nil && (factor.state != nil || !device.state.matchesSession(s, a))) {
		return Session{}, ErrInvalidSession
	}
	if (s.Authentication.Proof.Purpose == PasskeyMFAPrimaryPurpose || s.Authentication.Proof.Purpose == OAuthMFAPrimaryPurpose) && factor.state == nil {
		// This newly selected primary is deliberately non-final. Losing its
		// independently completed factor must not reconstruct a usable session.
		return Session{}, ErrInvalidSession
	}
	if s.Authentication.Kind == AuthenticationVerified && s.Authentication.Proof.Purpose == PasswordMFAPrimaryPurpose && factor.state == nil {
		// A verified password comparison retained for MFA is not final either.
		// Only a trusted device, checked above, replaces its factor.
		return Session{}, ErrInvalidSession
	}
	if factor.state != nil {
		p := factor.state
		// Security-key completion is selected only for an original password or
		// identity/oauth primary. Other primary owners require their own native
		// composition.
		if p.Method == "security-key" && (s.Authentication.Kind != AuthenticationVerified || s.Authentication.Proof.Method != "password" && s.Authentication.Proof.Method != "oauth") {
			return Session{}, ErrInvalidSession
		}
		remember, err := s.Remember.Bindings()
		if err != nil || !a.Factor.Present || a.Factor.Binding.Version != p.FactorAuthorityVersion || p.Remember != remember || s.IssuedAt.Before(p.VerifiedAt) || !s.IssuedAt.Before(p.ValidUntil) {
			return Session{}, ErrInvalidSession
		}
		switch s.Authentication.Kind {
		case AuthenticationMagicLink:
			if magicLink.state == nil || p.PrimaryCommandID != magicLink.state.CommandID || p.VerifiedAt.Before(magicLink.state.AuthenticatedAt) || p.ValidUntil.After(magicLink.state.ValidUntil) {
				return Session{}, ErrInvalidSession
			}
		case AuthenticationOTP:
			// Only the selected SMS-code primary followed by TOTP is admitted;
			// the factor cannot outlive or predate the original code admission.
			if otp.state == nil || p.Method != "totp" || p.PrimaryCommandID != otp.state.CommandID || p.VerifiedAt.Before(otp.state.AuthenticatedAt) || p.ValidUntil.After(otp.state.ValidUntil) || otp.state.IdentifierKind != identity.IdentifierPhone {
				return Session{}, ErrInvalidSession
			}
		case AuthenticationVerified:
			primary := s.Authentication.Proof
			password := primary.Method == "password" && primary.Assurance == authentication.AssuranceSingleFactor && primary.Purpose == PasswordMFAPrimaryPurpose && !a.Passkey.Present
			passkey := primary.Method == "passkey" && primary.Assurance == authentication.AssurancePhishingResistant && primary.Purpose == PasskeyMFAPrimaryPurpose && a.Passkey.Present
			oauth := primary.Method == "oauth" && primary.Assurance == authentication.AssuranceSingleFactor && primary.Purpose == OAuthMFAPrimaryPurpose && !a.Passkey.Present
			if (!password && !passkey && !oauth) || string(p.PrimaryCommandID) != string(primary.ID) || !factorFollowsPrimary(p.VerifiedAt, primary.IssuedAt) || p.ValidUntil.After(primary.ExpiresAt) || a.Organization.Present && !(password && (p.Method == "totp" || p.Method == "otp" || p.Method == "security-key")) {
				return Session{}, ErrInvalidSession
			}
		default:
			return Session{}, ErrInvalidSession
		}
	}
	authenticatedAt := s.Authentication.at()
	switch s.Authentication.Kind {
	case AuthenticationVerified, AuthenticationTrustedDevice:
		m := s.Authentication
		if m.ProofVersion == 0 || !authorityKey(m.CredentialID, 128) || m.CredentialVersion == 0 || m.AnonymousAt != (time.Time{}) || !validTime(m.Proof.ExpiresAt) {
			return Session{}, ErrInvalidSession
		}
		use := authentication.ProofUse{Tenant: string(s.TenantID), Subject: string(s.UserID), Audience: s.Audience, Purpose: m.Proof.Purpose, Now: m.Proof.IssuedAt}
		proof, err := authentication.NewProof(authentication.ProofSpec(m.Proof))
		if err != nil || proof.Validate(use) != nil {
			return Session{}, ErrInvalidSession
		}
		s.Authentication.Proof = proof
		s.Authentication.CredentialID = strings.Clone(m.CredentialID)
	case AuthenticationAnonymous:
		m := s.Authentication
		if m.Proof != (authentication.Proof{}) || m.ProofVersion != 0 || m.CredentialID != "" || m.CredentialVersion != 0 || !validTime(m.AnonymousAt) || a.Factor.Present || a.Passkey.Present {
			return Session{}, ErrInvalidSession
		}
	case AuthenticationOTP:
		if otp.state == nil || s.Authentication != (AuthenticationMetadata{Kind: AuthenticationOTP}) || a.Organization.Present || a.Factor.Present != (factor.state != nil) || a.Passkey.Present ||
			s.IssuedAt.Before(otp.state.AuthenticatedAt) || !s.IssuedAt.Before(otp.state.ValidUntil) {
			return Session{}, ErrInvalidSession
		}
		authenticatedAt = otp.state.AuthenticatedAt
	case AuthenticationMagicLink:
		if magicLink.state == nil || s.Authentication != (AuthenticationMetadata{Kind: AuthenticationMagicLink}) || a.Organization.Present || a.Factor.Present != (factor.state != nil) || a.Passkey.Present ||
			s.IssuedAt.Before(magicLink.state.AuthenticatedAt) || !s.IssuedAt.Before(magicLink.state.ValidUntil) {
			return Session{}, ErrInvalidSession
		}
		authenticatedAt = magicLink.state.AuthenticatedAt
	default:
		return Session{}, ErrInvalidSession
	}
	// A completed factor stamps IssuedAt and LastActivityAt on the database
	// clock while a password, passkey or OAuth primary proof, the
	// authentication time, keeps the clock that issued it. Only such a record
	// judges its authentication time across clocks; single-clock records stay
	// exact.
	shapeAt := s.LastActivityAt
	if factor.state != nil {
		if shapeAt, err = identity.DeadlineInstant(s.LastActivityAt, authenticatedAt); err != nil {
			return Session{}, ErrInvalidSession
		}
	}
	if _, err = s.Remember.Evaluate(shapeAt, s.IssuedAt, s.LastActivityAt, authenticatedAt); err != nil {
		return Session{}, ErrInvalidSession
	}
	s.SessionID = strings.Clone(s.SessionID)
	s.FamilyID = strings.Clone(s.FamilyID)
	s.TenantID = identity.TenantID(strings.Clone(string(s.TenantID)))
	s.UserID = identity.UserID(strings.Clone(string(s.UserID)))
	s.Audience = strings.Clone(s.Audience)
	return Session{state: &sessionState{spec: s, otp: otp, magicLink: magicLink, mfa: factor, device: device}}, nil
}

func (m AuthenticationMetadata) at() time.Time {
	if m.Kind == AuthenticationAnonymous {
		return m.AnonymousAt
	}
	return m.Proof.IssuedAt
}

// Bindings returns the original owned base projection for trusted adapters.
// Complete serialization/equality must also retain CSRFState and
// each authentication projection. Bindings alone cannot reconstruct records
// requiring separate provenance and deliberately produces a tokenless record
// for other supported variants.
// Scope and lookup values correlate people/activity; never log them. Returned
// Remember and Authority values retain immutable state, not renewed freshness.
func (s Session) Bindings() (SessionSpec, error) {
	if s.state == nil {
		return SessionSpec{}, ErrInvalidSession
	}
	return s.state.spec, nil
}

// NewSessionWithCSRF freezes a base record and exact synchronizer state without
// changing SessionSpec's compatibility shape. The state must bind its exact
// tenant, session and positive version; zero is invalid. Use NewSession for
// explicitly tokenless legacy/bearer profiles. This grants no authentication,
// primary liveness or storage/transaction guarantee. Adapters must persist both
// Bindings and CSRFState; lossy reconstruction is not an equivalent session.
func NewSessionWithCSRF(spec SessionSpec, state CSRFState) (Session, error) {
	s, e := NewSession(spec)
	if e != nil {
		return Session{}, e
	}
	return attachCSRF(s, state)
}

func attachCSRF(s Session, state CSRFState) (Session, error) {
	spec := s.state.spec
	if state.state == nil || state.state.spec.Binding != (CSRFBinding{TenantID: spec.TenantID, SessionID: spec.SessionID, SessionVersion: spec.Version}) {
		return Session{}, ErrInvalidSession
	}
	s.state.csrf = state
	return s, nil
}

// CSRFState returns immutable digest-only synchronizer state. Zero session and
// explicitly tokenless records return zero state, which denies every check.
// This is a structural projection, never current primary authority; do not
// authorize a mutation from cached or historical state. Complete storage must
// retain this together with Bindings, never raw CSRF or bearer credentials.
func (s Session) CSRFState() CSRFState {
	if s.state == nil {
		return CSRFState{}
	}
	return s.state.csrf
}

func csrfSpec(s Session) CSRFStateSpec {
	state := s.CSRFState()
	if state.state == nil {
		return CSRFStateSpec{}
	}
	return state.state.spec
}

// DeadlineInstant returns the instant at which a check reading now judges
// this session. A sign-in stamps IssuedAt, LastActivityAt and the
// authentication time (the proof's issue time, the anonymous creation time or
// the OTP or magic-link authentication time) on either the application clock
// or the database clock, so a check on the other clock cannot order them. It
// is identity.DeadlineInstant over those three times: pass the result to
// Lifetime instead of now. A stamp up to identity.MaximumStampLead ahead of
// now is admitted, and every deadline is still judged no earlier than now.
//
// A stamp further ahead returns identity.ErrStampAhead, a zero now returns
// identity.ErrInvalidDeadlineTime, and a zero Session returns
// ErrInvalidSession.
func (s Session) DeadlineInstant(now time.Time) (time.Time, error) {
	if s.state == nil {
		return time.Time{}, ErrInvalidSession
	}
	p := s.state.spec
	return identity.DeadlineInstant(now, p.IssuedAt, p.LastActivityAt, s.authenticatedAt())
}

// LifetimeAcross evaluates Lifetime at s.DeadlineInstant(now). Use it wherever
// a check reads one clock and the session may have been stamped on another:
// the database clock, or another application host. A stamp up to
// identity.MaximumStampLead ahead of now is admitted, and every deadline is
// still judged no earlier than now. An exact Lifetime(now) is reserved for a
// check that reads the very clock that stamped the session. A zero now or a
// stamp beyond the lead returns ErrInvalidTime, as Lifetime does for an
// invalid timeline, joined with identity.ErrInvalidDeadlineTime or
// identity.ErrStampAhead; a zero Session returns ErrInvalidSession.
func (s Session) LifetimeAcross(now time.Time) (Lifetime, error) {
	at, err := s.acrossInstant(now)
	if err != nil {
		return Lifetime{}, err
	}
	return s.Lifetime(at)
}

// acrossInstant is DeadlineInstant with LifetimeAcross's error identities.
func (s Session) acrossInstant(now time.Time) (time.Time, error) {
	at, err := s.DeadlineInstant(now)
	if errors.Is(err, ErrInvalidSession) {
		return time.Time{}, err
	}
	if err != nil {
		return time.Time{}, errors.Join(ErrInvalidTime, err)
	}
	return at, nil
}

// Lifetime evaluates only recorded timestamps and immutable lifetime policy.
// It does not check active status, proof authority, revocation, versions or a
// store; positive output must never be used alone to authenticate a credential.
// Trusted-device sessions never satisfy this generic freshness predicate.
func (s Session) Lifetime(now time.Time) (Lifetime, error) {
	if s.state == nil {
		return Lifetime{}, ErrInvalidSession
	}
	p := s.state.spec
	lifetime, err := p.Remember.Evaluate(now, p.IssuedAt, p.LastActivityAt, s.authenticatedAt())
	if s.state.device.state != nil {
		lifetime.Fresh = false
	}
	return lifetime, err
}

// Format redacts identifiers, metadata and correlated lookup values.
func (s Session) Format(f fmt.State, _ rune) { io.WriteString(f, "session.Session(redacted)") }

// MarshalJSON denies implicit encoding; use explicit trusted Bindings instead.
func (s Session) MarshalJSON() ([]byte, error) { return nil, ErrSecretSerialization }

// MarshalText denies implicit encoding and map-key disclosure.
func (s Session) MarshalText() ([]byte, error) { return nil, ErrSecretSerialization }

// factorFollowsPrimary reports whether a factor verified at verifiedAt may
// complete a primary proof issued at primaryAt. The database clock stamps a
// TOTP, recovery-code or security-key verification and the application clock
// stamps the password or passkey primary, so the primary may lead the
// verification by at most identity.MaximumStampLead. The session record
// CHECK admits the same lead once MFAClockLeadMigrationSource is installed.
func factorFollowsPrimary(verifiedAt, primaryAt time.Time) bool {
	_, err := identity.DeadlineInstant(verifiedAt, primaryAt)
	return err == nil
}
