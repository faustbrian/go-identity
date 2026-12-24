package session

import (
	"fmt"
	"io"
	"strings"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
)

// PasswordMFAPrimaryPurpose identifies historical, non-final password comparison
// evidence in a completed MFA session. It is not a completed signin proof and
// must never be accepted by a single-factor or AuthenticatedProof issuer.
const PasswordMFAPrimaryPurpose auth.Purpose = "identity.password.mfa-primary"

// PasskeyMFAPrimaryPurpose identifies an original verified UV assertion that
// still requires the configured independent enrolled factor. It is not a final
// session-issue proof, and a passkey signin is not itself a TOTP/OTP enrollment.
const PasskeyMFAPrimaryPurpose auth.Purpose = "identity.passkey.mfa-primary"

// OAuthMFAPrimaryPurpose identifies an original identity/oauth signin whose
// verified user still required an enrolled factor. It is not a final
// session-issue proof, and the provider signin is not itself a factor.
const OAuthMFAPrimaryPurpose auth.Purpose = "identity.oauth.mfa-primary"

// MFAAuthenticationSpec is historical, secret-free second-factor provenance.
// CommandID names completion, PrimaryCommandID the original primary admission,
// and ContinuationID/ScopeDigest the unchanged one-use child. ContinuationVersion
// is the version before completion. OTP, TOTP, security-key and recovery-code profiles are distinct;
// recovery requires its immutable set identity/epoch in addition to the original
// factor enrollment. Set regeneration cannot silently substitute that provenance.
// Security-key metadata is selected only with an original password primary;
// it never treats a passkey sign-in as an enrolled factor. Remember is the exact
// original resolved policy, not a new default. VerifiedAt is factor time, never
// the session's primary-authentication freshness origin. ValidUntil is the
// original continuation expiry, not a positive-authority lease or session expiry.
// Filling these fields does not certify authentication or committed effects.
type MFAAuthenticationSpec struct {
	CommandID, PrimaryCommandID, ContinuationID identity.CommandID
	ContinuationScopeDigest                     [32]byte
	Method, FactorID                            string
	RecoverySetID                               identity.CommandID `json:",omitempty"`
	RecoverySetVersion                          uint64             `json:",omitempty"`
	EnrollmentVersion, FactorAuthorityVersion   uint64
	ContinuationVersion                         uint64
	Remember                                    RememberPolicySpec
	VerifiedAt, ValidUntil                      time.Time
}

// MFAAuthentication freezes historical completion metadata. Zero is invalid;
// copies are immutable and concurrency-safe. Native issuance must independently
// authenticate the original primary, child and factor and commit their effects.
type MFAAuthentication struct{ state *MFAAuthenticationSpec }

// NewMFAAuthentication validates and copies bounded metadata without IO, clock
// reads or proof creation. All IDs are canonical random128 identities, versions
// positive and residual continuation lifetime at most five minutes. Rebuilding
// historical state does not recheck current authority or renew authentication.
func NewMFAAuthentication(p MFAAuthenticationSpec) (MFAAuthentication, error) {
	for _, id := range []identity.CommandID{p.CommandID, p.PrimaryCommandID, p.ContinuationID, identity.CommandID(p.FactorID)} {
		if _, err := identity.ParseCommandID(string(id)); err != nil {
			return MFAAuthentication{}, ErrInvalidSession
		}
	}
	// ValidUntil is the continuation deadline on the application clock and
	// VerifiedAt a database stamp, so the 5-minute ceiling admits
	// identity.MaximumStampLead, as the session record CHECK does.
	if p.CommandID == p.PrimaryCommandID || p.CommandID == p.ContinuationID || p.PrimaryCommandID == p.ContinuationID || p.ContinuationScopeDigest == ([32]byte{}) || p.EnrollmentVersion == 0 || p.FactorAuthorityVersion == 0 || p.ContinuationVersion == 0 || !validTime(p.VerifiedAt) || !validTime(p.ValidUntil) || !p.ValidUntil.After(p.VerifiedAt) || p.ValidUntil.Sub(p.VerifiedAt) > 5*time.Minute+identity.MaximumStampLead {
		return MFAAuthentication{}, ErrInvalidSession
	}
	switch p.Method {
	case "totp", "otp", "security-key":
		if p.RecoverySetID != "" || p.RecoverySetVersion != 0 {
			return MFAAuthentication{}, ErrInvalidSession
		}
	case "recovery-code":
		if _, err := identity.ParseCommandID(string(p.RecoverySetID)); err != nil || p.RecoverySetVersion == 0 {
			return MFAAuthentication{}, ErrInvalidSession
		}
	default:
		return MFAAuthentication{}, ErrInvalidSession
	}
	if _, err := NewRememberPolicy(p.Remember); err != nil {
		return MFAAuthentication{}, ErrInvalidSession
	}
	p.CommandID = identity.CommandID(strings.Clone(string(p.CommandID)))
	p.PrimaryCommandID = identity.CommandID(strings.Clone(string(p.PrimaryCommandID)))
	p.ContinuationID = identity.CommandID(strings.Clone(string(p.ContinuationID)))
	p.RecoverySetID = identity.CommandID(strings.Clone(string(p.RecoverySetID)))
	p.Method, p.FactorID = strings.Clone(p.Method), strings.Clone(p.FactorID)
	p.VerifiedAt, p.ValidUntil = p.VerifiedAt.UTC().Round(0), p.ValidUntil.UTC().Round(0)
	return MFAAuthentication{state: &p}, nil
}

// Bindings returns owned historical metadata, not proof or issuance permission.
func (m MFAAuthentication) Bindings() (MFAAuthenticationSpec, error) {
	if m.state == nil {
		return MFAAuthenticationSpec{}, ErrInvalidSession
	}
	return *m.state, nil
}

// NewSessionWithMagicLinkMFA reconstructs complete primary and factor metadata.
// Original primary time controls freshness; MFA cannot substitute its admission
// or upgrade Remember. Factor authority is required and must match this exact
// generation. Organization/passkey variants are not supported by this profile.
// This structural constructor grants no authentication or storage authority.
func NewSessionWithMagicLinkMFA(s SessionSpec, primary MagicLinkAuthentication, factor MFAAuthentication) (Session, error) {
	if primary.state == nil || factor.state == nil || s.Authentication.Kind != AuthenticationMagicLink {
		return Session{}, ErrInvalidSession
	}
	return newSessionWithMFA(s, OTPAuthentication{}, primary, factor)
}

// NewSessionWithMagicLinkMFAAndCSRF preserves all three trusted projections.
// Synchronizer state must bind the exact tenant/session/version. No token,
// transaction, factor verification or authority refresh occurs here.
func NewSessionWithMagicLinkMFAAndCSRF(s SessionSpec, primary MagicLinkAuthentication, factor MFAAuthentication, csrf CSRFState) (Session, error) {
	r, err := NewSessionWithMagicLinkMFA(s, primary, factor)
	if err != nil {
		return Session{}, err
	}
	return attachCSRF(r, csrf)
}

// NewSessionWithOTPMFA reconstructs an original phone SMS-code primary and its
// completed TOTP factor. The OTP projection keeps the original code admission
// time and deadline; the factor cannot predate or outlive it, and factor
// authority must match this exact generation. Only TOTP is admitted. This
// structural constructor grants no authentication or storage authority.
func NewSessionWithOTPMFA(s SessionSpec, primary OTPAuthentication, factor MFAAuthentication) (Session, error) {
	if primary.state == nil || factor.state == nil || s.Authentication.Kind != AuthenticationOTP {
		return Session{}, ErrInvalidSession
	}
	return newSessionWithMFA(s, primary, MagicLinkAuthentication{}, factor)
}

// NewSessionWithOTPMFAAndCSRF also retains the exact synchronizer state bound
// to this tenant/session/version. No token, transaction or factor check occurs.
func NewSessionWithOTPMFAAndCSRF(s SessionSpec, primary OTPAuthentication, factor MFAAuthentication, csrf CSRFState) (Session, error) {
	r, err := NewSessionWithOTPMFA(s, primary, factor)
	if err != nil {
		return Session{}, err
	}
	return attachCSRF(r, csrf)
}

// NewSessionWithPasswordMFA reconstructs original password credential metadata
// and its completed second factor. The primary projection remains single-factor
// historical evidence: this constructor neither upgrades it nor authenticates
// it. Its purpose must be PasswordMFAPrimaryPurpose rather than session-issue.
// Its ID must name the factor's original PrimaryCommandID, its credential
// ID/version must be retained, and its original time and expiry bound the factor.
// Factor authority and the unchanged resolved remember policy are required.
// Native issuance must independently validate the committed password primary,
// current credential, browser, child and factor in the protected transaction.
// Organization and passkey variants fail closed. No IO or issuance occurs.
func NewSessionWithPasswordMFA(s SessionSpec, factor MFAAuthentication) (Session, error) {
	if factor.state == nil || s.Authentication.Kind != AuthenticationVerified || s.Authentication.Proof.Method != "password" {
		return Session{}, ErrInvalidSession
	}
	return newSessionWithMFA(s, OTPAuthentication{}, MagicLinkAuthentication{}, factor)
}

// NewSessionWithPasswordMFAAndCSRF also retains the exact synchronizer digest
// bound to this tenant/session/version. It creates no token or authority lease.
func NewSessionWithPasswordMFAAndCSRF(s SessionSpec, factor MFAAuthentication, csrf CSRFState) (Session, error) {
	r, err := NewSessionWithPasswordMFA(s, factor)
	if err != nil {
		return Session{}, err
	}
	return attachCSRF(r, csrf)
}

// NewSessionWithPasskeyMFA reconstructs trusted historical UV-passkey and
// independently completed factor metadata. It preserves the original credential,
// primary time/expiry, passkey/factor epochs and resolved remember policy. The
// non-final primary purpose must be PasskeyMFAPrimaryPurpose. No proof, factor
// verification, current authority, token or persistence is created here. The
// native completion must authenticate both original owners in its sole Work.
func NewSessionWithPasskeyMFA(s SessionSpec, factor MFAAuthentication) (Session, error) {
	if factor.state == nil || s.Authentication.Kind != AuthenticationVerified || s.Authentication.Proof.Method != "passkey" {
		return Session{}, ErrInvalidSession
	}
	return newSessionWithMFA(s, OTPAuthentication{}, MagicLinkAuthentication{}, factor)
}

// NewSessionWithOAuthMFA reconstructs trusted historical identity/oauth signin
// and independently completed factor metadata. The non-final primary purpose
// must be OAuthMFAPrimaryPurpose; credential, primary time/expiry, factor
// epoch and resolved remember policy are preserved. Nothing is authenticated
// or persisted here: the native completion must prove both originals.
func NewSessionWithOAuthMFA(s SessionSpec, factor MFAAuthentication) (Session, error) {
	if factor.state == nil || s.Authentication.Kind != AuthenticationVerified || s.Authentication.Proof.Method != "oauth" {
		return Session{}, ErrInvalidSession
	}
	return newSessionWithMFA(s, OTPAuthentication{}, MagicLinkAuthentication{}, factor)
}

// NewSessionWithOAuthMFAAndCSRF also retains the exact synchronizer state
// bound to this tenant/session/version. Reconstruction creates no credential.
func NewSessionWithOAuthMFAAndCSRF(s SessionSpec, factor MFAAuthentication, csrf CSRFState) (Session, error) {
	r, err := NewSessionWithOAuthMFA(s, factor)
	if err != nil {
		return Session{}, err
	}
	return attachCSRF(r, csrf)
}

// NewSessionWithPasskeyMFAAndCSRF also retains the exact synchronizer state
// bound to this tenant/session/version. Reconstruction creates no credential.
func NewSessionWithPasskeyMFAAndCSRF(s SessionSpec, factor MFAAuthentication, csrf CSRFState) (Session, error) {
	r, err := NewSessionWithPasskeyMFA(s, factor)
	if err != nil {
		return Session{}, err
	}
	return attachCSRF(r, csrf)
}

// MFAAuthentication returns historical factor metadata, never current proof.
// Complete stores, cache, equality, update and rotation must retain it together
// with the original primary provenance. Zero and single-factor sessions deny.
func (s Session) MFAAuthentication() MFAAuthentication {
	if s.state == nil {
		return MFAAuthentication{}
	}
	return s.state.mfa
}

func mfaSpec(s Session) MFAAuthenticationSpec {
	p, _ := s.MFAAuthentication().Bindings()
	return p
}

// Format redacts correlated factor and continuation metadata for every verb.
func (MFAAuthentication) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "session.MFAAuthentication(redacted)")
}

// MarshalJSON rejects implicit metadata export; trusted stores use Bindings.
func (MFAAuthentication) MarshalJSON() ([]byte, error) { return nil, ErrSecretSerialization }

// MarshalText rejects implicit export and map-key disclosure.
func (MFAAuthentication) MarshalText() ([]byte, error) { return nil, ErrSecretSerialization }
