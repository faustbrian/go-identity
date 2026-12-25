package passwordpostgres

import (
	"context"
	"encoding/base64"

	identity "github.com/faustbrian/go-identity"
	password "github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
)

type userAnonymizeVerification struct {
	command  identity.Command
	digest   [32]byte
	audience string
}

func newUserAnonymizeVerification(command identity.Command, baseAudience string) (*userAnonymizeVerification, error) {
	intent, ok := command.UserAnonymize()
	// The 32-byte digest needs 43 unpadded base64url bytes and one separator.
	// The existing signed authentication audience is bounded to 256 bytes.
	if !ok || string(intent.Binding.ActorID) == string(intent.Binding.UserID) || !reauthenticationText(baseAudience, 212) {
		return nil, identity.ForbiddenError{}
	}
	digest, err := kernel.UserAnonymizeProofDigest(command)
	if err != nil || digest == ([32]byte{}) {
		return nil, identity.ForbiddenError{}
	}
	return &userAnonymizeVerification{
		command: command, digest: digest,
		audience: baseAudience + "." + base64.RawURLEncoding.EncodeToString(digest[:]),
	}, nil
}

// VerifyUserAnonymize issues an original password proof only for the exact
// typed distinct-target administrative intent. Target authority and versions
// are fenced in the same Work as the password proof, audit and outbox. The
// configured base audience governs policy; the signed audience additionally
// binds the immutable target intent. Cookie and stored CSRF custody are
// mandatory. This enables no route, bearer fallback or generic issuance.
// Failed or ambiguous delivery retains the existing command/outcome semantics
// without proof redelivery or automatic password retries.
func (s *CookieVerificationWorkflow) VerifyUserAnonymize(ctx context.Context, r password.CookieVerificationRequest, command identity.Command) (password.VerificationResult, error) {
	if s == nil || s.native == nil || s.keys == nil || ctx == nil {
		return password.VerificationResult{}, password.ErrPasswordWork
	}
	if err := identity.CallerCause(ctx); err != nil {
		return password.VerificationResult{}, err
	}
	if err := r.Validate(); err != nil {
		return password.VerificationResult{}, err
	}
	p := r.Request
	if p.Target.Purpose != "identity.password.verify" || p.Target.Action != identity.UserAnonymizeOperation {
		return password.VerificationResult{}, identity.ForbiddenError{}
	}
	selected, err := newUserAnonymizeVerification(command, p.Target.Audience)
	if err != nil {
		return password.VerificationResult{}, err
	}
	result, err := s.native().verifyWithSelectedIntent(ctx, ReauthenticationRequest{
		TenantID: p.TenantID, Session: p.Session, Password: p.Password,
		Target: ReauthenticationTarget{Purpose: p.Target.Purpose, Action: p.Target.Action, Audience: p.Target.Audience},
		Caller: p.Caller, Network: p.Network, Device: p.Device,
	}, &reauthenticationCSRF{token: r.CSRFToken, keys: s.keys()}, nil, selected)
	return portableVerificationResult(result), err
}
