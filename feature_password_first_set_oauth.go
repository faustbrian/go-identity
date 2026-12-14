package identity

import (
	"strings"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	authproof "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	primitive "github.com/faustbrian/go-password/v2"
)

type oauthFirstPasswordCommandState struct {
	hash   primitive.EncodedHash
	cookie auth.BearerCredential
	proof  authproof.ReauthenticationProof
}

// OAuthFirstPasswordOperation names the existing-self-user, record-required
// first-password operation protected by the original OAuth reauthentication
// proof. It is distinct from the OTP first-password and password-change schemas.
// A descriptor carries no authentication or mutation authority.
func OAuthFirstPasswordOperation() FeatureOperation {
	return FeatureOperation{Owner: "identity/password", OperationID: "identity.password.set", SchemaID: "password-set.oauth-reauth-v1", SchemaVersion: 1, SubjectRequirement: FeatureSubjectUser, RecordRequirement: FeatureRecordRequired}
}

// NewFeatureOAuthFirstPasswordCommand retains the exact prepared verifier,
// original browser-session cookie and original OAuth reauthentication proof in
// joint opaque custody. It admits only OAuthFirstPasswordOperation with a self
// user actor, an upstream EncodedHash with 1..16384 visible ASCII bytes, and a
// canonical unpadded base64url cookie of 32..64 bytes. The single-factor OAuth
// proof must structurally bind this tenant, user and identity.password.set as
// both purpose and action. Its original session/version and nanosecond instants
// are retained, never rounded or renewed.
//
// Validation uses the original issuance instant, not a current clock. It grants
// no signed provenance, current freshness, session possession, absence of an
// existing password, hash policy or mutation authority. The native owner must
// bind all original custody into its keyed intent and atomically admit current
// session/provider/credential/factor authority, consume the proof, and create
// the initial verifier with required session effects. No OTP or password proof
// fallback is admitted. Every legacy accessor rejects this variant.
//
// Construction performs no IO, callbacks or goroutines. Invalid input returns
// zero Command and a redacted error. Copies are immutable and safe for concurrent
// reads. Discard secret-bearing copies after bounded use; Go cannot guarantee
// complete immutable verifier/cookie erasure. Never log or serialize custody.
func NewFeatureOAuthFirstPasswordCommand(spec FeatureCommandSpec, hash primitive.EncodedHash, cookie auth.BearerCredential, proof authproof.ReauthenticationProof) (Command, error) {
	binding := spec.Binding
	if spec.Operation != OAuthFirstPasswordOperation() || binding.ActorKind != authorization.SubjectUser || binding.ActorID != ActorID(binding.UserID) || !validPasswordHashTransport(hash.String()) {
		return Command{}, invalidFeatureCommand()
	}
	if proof.Proof.Method != "oauth" || proof.Proof.Assurance != authproof.AssuranceSingleFactor {
		return Command{}, invalidFeatureCommand()
	}
	use := authproof.ReauthenticationUse{
		ProofUse:  authproof.ProofUse{Tenant: string(binding.TenantID), Subject: string(binding.UserID), Purpose: "identity.password.set", Audience: proof.Proof.Audience, Now: proof.Proof.IssuedAt},
		SessionID: proof.SessionID, SessionVersion: proof.SessionVersion, Action: spec.Operation.OperationID, MaximumAge: 24 * time.Hour,
	}
	if proof.Validate(use) != nil {
		return Command{}, invalidFeatureCommand()
	}
	frozenProof, err := authproof.NewProof(authproof.ProofSpec(proof.Proof))
	if err != nil {
		return Command{}, invalidFeatureCommand()
	}
	proof.Proof = frozenProof
	proof.SessionID, proof.Action = strings.Clone(proof.SessionID), strings.Clone(proof.Action)
	frozenCookie, err := freezeFeatureBearer(cookie, 32, 64)
	if err != nil {
		return Command{}, err
	}
	c, err := NewFeatureCommand(spec)
	if err != nil {
		return Command{}, err
	}
	state := oauthFirstPasswordCommandState{hash: hash, cookie: frozenCookie, proof: proof}
	// Reuse the closed first-password discriminator so older accessors cannot
	// omit any OAuth custody. The outer closure also defeats fmt reflection.
	c.feature.passwordFirstSet = func() passwordFirstSetCommandState {
		return passwordFirstSetCommandState{oauth: &state}
	}
	return c, nil
}

func (c Command) oauthFirstPasswordState() (oauthFirstPasswordCommandState, bool) {
	s, ok := c.passwordFirstSetStateFor(OAuthFirstPasswordOperation())
	if !ok || s.oauth == nil || s.hash.String() != "" || s.bearer.Token() != "" {
		return oauthFirstPasswordCommandState{}, false
	}
	if _, err := s.code.CommandDigest([32]byte{1}, "identity.command.validation"); err == nil {
		return oauthFirstPasswordCommandState{}, false
	}
	return *s.oauth, true
}

// OAuthFirstPasswordFeature returns independently owned verifier/cookie/proof-free
// metadata only for the exact dedicated joint-custody variant. Zero, mixed and
// other variants deny. Projection mutation cannot change retained intent. This
// grants no execution authority; native mapping must also select and exhaustively
// bind OAuthFirstPasswordCustody. No IO or callbacks run.
func (c Command) OAuthFirstPasswordFeature() (FeatureCommandSpec, bool) {
	if _, ok := c.oauthFirstPasswordState(); !ok {
		return FeatureCommandSpec{}, false
	}
	return cloneFeatureSpec(c.feature.spec), true
}

// OAuthFirstPasswordCustody borrows the exact original verifier, browser-session
// cookie and OAuth reauthentication proof together, in that order. Zero, mixed
// and other variants return zero values and false. Borrowing grants no proof
// provenance, freshness, consumption or transaction authority. Never serialize,
// log or persist these values in command journals, recovery records or public
// responses; verifier persistence belongs only to the native password adapter.
// Concurrent immutable reads are safe; discard borrowed copies after bounded use.
func (c Command) OAuthFirstPasswordCustody() (primitive.EncodedHash, auth.BearerCredential, authproof.ReauthenticationProof, bool) {
	s, ok := c.oauthFirstPasswordState()
	return s.hash, s.cookie, s.proof, ok
}
