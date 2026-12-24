package phonehttp

import (
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/session"
)

type signupVerifyExpected struct {
	TenantID      identity.TenantID
	SendCommandID identity.CommandID
	ChallengeID   string
	Audience      string
	Cookie        session.CookiePolicy
	Now           time.Time
}

type signupVerifyResponse struct {
	Verified      bool                  `json:"verified"`
	CommandID     identity.CommandID    `json:"commandID,omitempty"`
	CommitOutcome string                `json:"commitOutcome"`
	SessionID     string                `json:"sessionID,omitempty"`
	Recovery      *VerificationRecovery `json:"recovery,omitempty"`
	Error         string                `json:"error,omitempty"`
}

// projectSignupVerifyResult is only for the selected native signup Verify
// result, never recovery or a caller-manufactured session. It preserves original
// code-free outcome correlation on failure, but reveals credentials only after
// all fresh-commit, initial-phone, scope and cookie checks. The eventual response
// owner must still protect headers and recheck cancellation at actual delivery;
// this helper does not write headers, run owners or establish durable authority.
func projectSignupVerifyResult(ctx context.Context, expected signupVerifyExpected, result otp.SigninResult, nativeErr error) (signupVerifyResponse, string, string, error) {
	out := signupVerifyResponse{CommitOutcome: "unknown", Error: "unavailable"}
	deny := func() (signupVerifyResponse, string, string, error) { return out, "", "", identityhttp.ErrUnavailable }
	if _, err := identity.ParseCommandID(string(result.Issuance.CommandID)); err == nil {
		out.CommandID = result.Issuance.CommandID
		out.CommitOutcome = outcome(result.Issuance.CommitOutcome)
	}
	original, recoveryErr := result.Recovery.Bindings()
	if recoveryErr == nil && original.SendCommandID == expected.SendCommandID && original.Attempt.TenantID == expected.TenantID && (out.CommandID == "" || original.Attempt.CommandID == out.CommandID) {
		if out.CommandID == "" {
			out.CommandID, out.CommitOutcome = original.Attempt.CommandID, "none"
		}
		wire := recoveryWire(otp.CheckRecoveryBindings(original))
		out.Recovery = &wire
	}
	if nativeErr != nil || ctx == nil || ctx.Err() != nil || out.CommandID == "" || out.CommandID != result.Issuance.CommandID || out.Recovery == nil || result.Issuance.CommitOutcome != identity.CommitOutcomeCommitted || result.Issuance.Replayed {
		return deny()
	}
	spec, err := result.Issuance.Session.Bindings()
	if err != nil || expected.Now.IsZero() {
		return deny()
	}
	// The database clock stamped the issued session and the application clock
	// reads expected.Now, so the session is judged at its deadline instant: a
	// stamp up to identity.MaximumStampLead ahead is admitted.
	now, err := result.Issuance.Session.DeadlineInstant(expected.Now)
	if err != nil || spec.TenantID != expected.TenantID || spec.Audience != expected.Audience || spec.SessionID != result.SessionID || !now.Before(spec.IssuedAt.Add(spec.Remember.AbsoluteTTL())) || result.Issuance.Cookie.Value != "" {
		return deny()
	}
	metadata, err := result.Issuance.Session.OTPAuthentication().Bindings()
	vector, authorityErr := spec.Authority.Bindings()
	csrfState, csrfErr := result.Issuance.Session.CSRFState().Bindings()
	// These are the native initial-account invariants enforced by
	// session.validatePhoneSignupRecord, not evidence that creation committed.
	if err != nil || authorityErr != nil || spec.Version != 1 || spec.FamilyVersion != 1 || metadata.IdentifierKind != identity.IdentifierPhone || metadata.IdentifierVersion != 1 || metadata.VerificationVersion != 1 || vector.User.Version != 1 || vector.Identifier.Version != 1 || vector.Credential.Version != 1 || vector.Authorization.Version != 1 {
		return deny()
	}
	if metadata.CommandID != out.CommandID || metadata.SendCommandID != expected.SendCommandID || expected.ChallengeID == "" || metadata.ChallengeID != expected.ChallengeID || metadata.AttemptID != string(original.Attempt.AttemptID) || !now.Before(metadata.ValidUntil) || csrfErr != nil || csrfState.Binding != (session.CSRFBinding{TenantID: expected.TenantID, SessionID: result.SessionID, SessionVersion: spec.Version}) {
		return deny()
	}
	if _, err := spec.Remember.Evaluate(now, spec.IssuedAt, spec.LastActivityAt, metadata.AuthenticatedAt); err != nil {
		return deny()
	}
	attributes, err := expected.Cookie.Attributes(spec.Remember, now, spec.IssuedAt.Add(spec.Remember.AbsoluteTTL()))
	issued := result.Issuance.Cookie
	if err != nil || attributes.Name == "__Host-identity_flow" || attributes.Name == "__Host-identity_device" || issued.Name != attributes.Name || issued.Path != attributes.Path || issued.Domain != "" || !issued.Secure || !issued.HttpOnly || issued.SameSite != attributes.SameSite || issued.Partitioned || len(issued.Unparsed) != 0 || issued.Raw != "" || issued.RawExpires != "" {
		return deny()
	}
	// Serialize the selected policy with only remaining original lifetime, as
	// the OTP HTTP owner does. Persistence attributes cannot extend the session.
	if attributes.MaxAge == 0 && (issued.MaxAge != 0 || !issued.Expires.IsZero()) || attributes.MaxAge > 0 && (issued.MaxAge <= 0 || issued.Expires.IsZero() || issued.Expires.After(spec.IssuedAt.Add(spec.Remember.AbsoluteTTL()))) {
		return deny()
	}
	csrf, err := result.CSRFToken.Reveal()
	if err != nil {
		return deny()
	}
	wire, err := result.Issuance.Token.Reveal()
	if err != nil {
		return deny()
	}
	if _, err := session.ParseToken(wire); err != nil || ctx.Err() != nil {
		return deny()
	}
	attributes.Value = wire
	out.Verified, out.SessionID, out.Error = true, result.SessionID, ""
	return out, attributes.String(), csrf, nil
}
