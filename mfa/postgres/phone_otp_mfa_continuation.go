package mfapostgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// PersistPhoneOTPContinuation stores the original pending TOTP-only challenge
// during the exact phone owner's protected Apply, after the coordinator checked
// its same-Work consuming OTP reservation. The primary correlation is that
// original command and its frozen keyed attempt fingerprint, not another proof
// journal. Frozen child/browser/subject scope and the current confirmed-TOTP
// generation must agree. No code comparison, session, capability or transaction
// is created here. Propagate every error to the sole coordinator; duplicate
// insertion cannot reset attempts or renew expiry, and all provisional effects
// still require final authority checks, child issuance and the original commit.
func PersistPhoneOTPContinuation(ctx context.Context, w kernel.Work, owner kernel.PhoneOTPMFAChallengeContributor, command identity.Command, c mfa.PartialAuthContinuation) error {
	if ctx == nil || owner == nil {
		return invalidAuthority()
	}
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return err
	}
	challenge, err := w.PhoneOTPMFAChallenge(owner)
	if err != nil {
		return err
	}
	primary, err := w.OTPConsumption(owner)
	if err != nil {
		return err
	}
	if !phoneOTPContinuationMatches(c, primary, challenge) {
		return identity.ForbiddenError{}
	}
	if err := requirePhoneOTPMFAFactors(ctx, w.Query, primary.Command, challenge); err != nil {
		return err
	}
	return persistContinuation(ctx, w, c, primary.Command, primary.Fingerprint, primary.Generation)
}

func phoneOTPContinuationMatches(c mfa.PartialAuthContinuation, primary kernel.OTPReservationBinding, challenge kernel.MFAContinuationPlan) bool {
	b := primary.Command
	if b.OperationID != "identity.phone.signin" || b.SchemaID != "identity.phone.signin.native-v1" || b.SchemaVersion != 1 || b.UserID != "" || b.RecordID != "" || b.AnonymousFlowID == "" || b.PolicyVersion != challenge.PolicyVersion || primary.Plan.Mode != kernel.OTPConsume {
		return false
	}
	s, err := c.Bindings()
	if err != nil || !legacyPrimaryContinuationOrigin(s) || len(s.AllowedMethods) != 1 || s.AllowedMethods[0] != "totp" {
		return false
	}
	digest, err := c.ScopeDigest()
	return err == nil && s.State == mfa.Pending && s.Version == 1 && s.ID == mfa.ContinuationID(challenge.ID) &&
		s.SubjectID == identity.SubjectID(challenge.UserID) && s.TenantID == b.TenantID && string(s.SourcePreAuthID) == b.AnonymousFlowID &&
		string(s.PrimaryProofID) == string(b.CommandID) && s.PrimaryProofDigest == primary.Plan.AttemptFingerprint &&
		digest == challenge.ScopeDigest && s.PolicyVersion == challenge.PolicyVersion && s.FactorVersion == challenge.FactorVersion &&
		s.IssuedAt.Equal(challenge.IssuedAt) && s.ExpiresAt.Equal(challenge.ExpiresAt)
}
