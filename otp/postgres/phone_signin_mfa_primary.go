package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/otp"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	"github.com/jackc/pgx/v5"
)

// MFAPhoneOTPPrimary is the original committed SMS-code first step behind an
// MFA continuation: its historical OTP provenance and the current verified
// phone recipient that still matches it. It is evidence for the completion
// owner, not authentication, a session or factor clearance.
type MFAPhoneOTPPrimary struct {
	CommandID      identity.CommandID
	Authentication session.OTPAuthenticationSpec
	Recipient      kernel.RecipientRecord
}

// Format redacts correlated historical authentication metadata.
func (MFAPhoneOTPPrimary) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("otp.postgres.MFAPhoneOTPPrimary(redacted)"))
}

// MarshalJSON denies implicit primary metadata export.
func (MFAPhoneOTPPrimary) MarshalJSON() ([]byte, error) { return nil, otp.ErrSensitiveSerialization }

// MarshalText denies implicit textual metadata export.
func (MFAPhoneOTPPrimary) MarshalText() ([]byte, error) { return nil, otp.ErrSensitiveSerialization }

// ReadMFAPhoneOTPPrimary authenticates the exact issued child, its committed
// phone-MFA signin history under current disclosure policy, the finalized SMS
// challenge that the original command consumed and the original browser
// possession, then rebuilds the original OTP provenance. The current phone
// recipient must still match the original identifier and epochs. Expired or
// consumed browser state is history, not a denial. This read consumes nothing
// and issues no session; the completion owner repeats every fence in Work.
// The continuation State/AttemptsRemaining and pending checks here are
// evidence only: the TOTP completion Work re-fences them atomically. Original
// history is disclosed under the caller's recovery disclosure policy action
// (identity.phone.signin.recover), so the completion caller must be allowed it.
func (s *PhoneSigninService) ReadMFAPhoneOTPPrimary(ctx context.Context, proof capability.Proof, continuation mfa.PartialAuthContinuation, cookie auth.BearerCredential, caller authorization.DecisionContext) (MFAPhoneOTPPrimary, error) {
	deny := func() (MFAPhoneOTPPrimary, error) { return MFAPhoneOTPPrimary{}, identity.ForbiddenError{} }
	if ctx == nil || s == nil || s.signin == nil || s.signin.phoneMFA == nil || caller.Validate() != nil {
		return deny()
	}
	m, signin := s.signin.phoneMFA, s.signin
	ctx, stop := context.WithTimeout(ctx, signin.sender.timeout)
	defer stop()
	scope, err := continuation.Bindings()
	if err != nil {
		return deny()
	}
	grant, origin, _, err := m.issuer.ReadIssuanceOrigin(ctx, signin.sender.pool, proof, "identity.mfa.complete")
	if err != nil {
		return MFAPhoneOTPPrimary{}, err
	}
	if continuation.Authorize(grant, m.issuerURL, time.Now()) != nil || string(scope.PrimaryProofID) != string(origin) || caller.Request.Tenant != authorization.TenantID(scope.TenantID) {
		return deny()
	}
	q := identity.RecoveryQuery{CommandID: origin, TenantID: scope.TenantID, AnonymousFlowID: string(scope.SourcePreAuthID), ActorID: identity.ActorID(caller.Request.Subject.ID), ActorKind: caller.Request.Subject.Kind, OperationID: "identity.phone.signin"}
	disclosure := signin.source.planCaller(caller, q)
	expected, record, present, err := m.recovery.QueryPhoneOTPMFAChallenge(ctx, q, disclosure)
	digest, derr := continuation.ScopeDigest()
	if err != nil || derr != nil || !present || record.Outcome != identity.CommitOutcomeCommitted || expected.ID != identity.CommandID(scope.ID) || expected.UserID != identity.UserID(scope.SubjectID) || expected.ScopeDigest != digest || expected.PolicyVersion != scope.PolicyVersion || expected.FactorVersion != scope.FactorVersion || !expected.IssuedAt.Equal(scope.IssuedAt) || !expected.ExpiresAt.Equal(scope.ExpiresAt) {
		return deny()
	}
	command, err := base64.RawURLEncoding.Strict().DecodeString(string(origin))
	if err != nil || len(command) != 16 {
		return deny()
	}
	var challenge, attempt string
	err = signin.sender.pool.Raw().QueryRow(ctx, `SELECT challenge_id,consumer_attempt_id FROM `+pgx.Identifier{signin.owner.schema}.Sanitize()+`.challenges
WHERE tenant_id=$1 AND consumer_command_id=$2 AND consumer_purpose='identity.phone.signin' AND state='finalized' AND consumer_attempt_fingerprint=$3`, string(scope.TenantID), command, scope.PrimaryProofDigest[:]).Scan(&challenge, &attempt)
	if errors.Is(err, pgx.ErrNoRows) {
		return deny()
	}
	if err != nil {
		return MFAPhoneOTPPrimary{}, custodyFailure(ctx)
	}
	flow, err := otp.NewPreAuthSendFlow(scope.SourcePreAuthID, cookie)
	if err != nil {
		return deny()
	}
	sourceCaller := caller.Clone()
	sourceCaller.Request.Action = "identity.phone.signin.recover"
	_, custody, _, err := signin.source.restoreSource(ctx, scope.TenantID, "", sourceCaller, flow, identity.CommandID(challenge))
	if errors.Is(err, errFlowPossession) {
		// Another browser's credential does not possess the original flow: a
		// definite refusal. Other custody, configuration and wiring faults
		// keep their own errors and are never reported as forbidden.
		return deny()
	}
	if err != nil {
		return MFAPhoneOTPPrimary{}, err
	}
	issued, err := custody.challenge.Bindings()
	if err != nil || custody.recipient == nil {
		return deny()
	}
	sent, err := issued.Continuation.Bindings()
	if err != nil || sent.Scope.Purpose != otp.PurposeSignin || sent.Scope.Channel != otp.ChannelSMS {
		return deny()
	}
	original := *custody.recipient
	if signin.owner.requireSigninRecipient(original) != nil || original.User.ID != identity.UserID(scope.SubjectID) {
		return deny()
	}
	current, err := signin.sender.owner.store.initiation.kernel.ResolveRecipient(ctx, original.Query)
	if err != nil {
		return MFAPhoneOTPPrimary{}, err
	}
	if current.Validate() != nil || current.Suppressed || current.User.ID != original.User.ID || current.Identifier != original.Identifier || current.Verification != original.Verification || current.UserAuthorityVersion != original.UserAuthorityVersion || current.IdentifierAuthorityVersion != original.IdentifierAuthorityVersion || current.CredentialAuthorityVersion != original.CredentialAuthorityVersion {
		return deny()
	}
	if continuation.RequirePending(time.Now()) != nil {
		return deny()
	}
	primary := session.OTPAuthenticationSpec{CommandID: origin, SendCommandID: identity.CommandID(challenge), ChallengeID: challenge, AttemptID: attempt, IdentifierID: original.Identifier.ID, IdentifierKind: original.Identifier.Kind, IdentifierVersion: original.Identifier.Version, VerificationVersion: original.Verification.Version, AuthenticatedAt: scope.IssuedAt, ValidUntil: scope.PrimaryProofExpiresAt}
	if _, err := session.NewOTPAuthentication(primary); err != nil {
		return deny()
	}
	return MFAPhoneOTPPrimary{CommandID: origin, Authentication: primary, Recipient: current}, nil
}
