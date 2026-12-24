package postgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

// oauthSigninAction is the original browser action of an identity/oauth
// signin flow, which the OAuth MFA challenge consumes in its place.
const oauthSigninAction = "identity.oauth.callback"

// ReserveOAuthMFAChallengePreAuth reserves the original OAuth signin browser
// for the identity.oauth.mfa-challenge command that follows that signin's
// sealed mfa-required output. Only the exact registered challenge owner's
// live protected Apply is admitted. The owner must first authenticate the
// retained signin output and propagate every error. It uses the existing
// pre-auth state machine and original timeline: no new replay authority,
// transaction or authentication proof.
func ReserveOAuthMFAChallengePreAuth(ctx context.Context, w kernel.Work, owner kernel.OAuthMFAChallengeContributor, command identity.Command, c Config, original session.PreAuthTransaction) error {
	use, err := oauthMFAChallengePreAuthUse(ctx, w, owner, command)
	if err != nil {
		return err
	}
	return transitionSelectedPreAuth(ctx, w, c, original, use, preAuthTransitionSelection{oauthMFAChallenge: true})
}

// FinalizeOAuthMFAChallengePreAuth consumes only this Work's original
// reservation after the continuation and its child are staged in the same
// transaction. A later failure must abort every effect together; exact
// retries use the coordinator's original receipt and never re-run it.
func FinalizeOAuthMFAChallengePreAuth(ctx context.Context, w kernel.Work, owner kernel.OAuthMFAChallengeContributor, command identity.Command, c Config, original session.PreAuthTransaction) error {
	use, err := oauthMFAChallengePreAuthUse(ctx, w, owner, command)
	if err != nil {
		return err
	}
	return transitionSelectedPreAuth(ctx, w, c, original, use, preAuthTransitionSelection{final: true, oauthMFAChallenge: true})
}

func oauthMFAChallengePreAuthUse(ctx context.Context, w kernel.Work, owner kernel.OAuthMFAChallengeContributor, command identity.Command) (PreAuthUse, error) {
	if ctx == nil || owner == nil {
		return PreAuthUse{}, identity.InvalidInputError{Field: "session_oauth_mfa_preauth"}
	}
	if err := ctx.Err(); err != nil {
		return PreAuthUse{}, err
	}
	b, fingerprint, generation, err := w.FeatureCommandIdentity(owner)
	if err != nil || w.RequireFeatureCommand(ctx, owner, command) != nil {
		return PreAuthUse{}, identity.ForbiddenError{}
	}
	return PreAuthUse{Command: b, Fingerprint: fingerprint, Generation: generation}, nil
}

// The challenge consumes the OAuth signin browser under its own command and
// policy, never a fabricated callback command. Only the session-issuance flow
// whose original action is the OAuth signin is admitted.
func validOAuthMFAChallengePreAuthUse(use PreAuthUse, original session.PreAuthTransactionSpec) bool {
	b, intent := use.Command, original.Binding.Intent
	return b.ValidateFor(kernel.OAuthMFAChallengeOperation()) == nil && b.UserID == "" && b.AnonymousFlowID == string(original.Binding.ID) &&
		b.TenantID == intent.TenantID && b.PolicyID == intent.PolicyID && b.PolicyVersion == intent.PolicyVersion &&
		intent.Purpose == session.PreAuthSessionIssuance && intent.Action == oauthSigninAction && use.Fingerprint != ([32]byte{}) && use.Generation != 0
}
