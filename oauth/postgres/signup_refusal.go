package postgres

import (
	"bytes"
	"context"
	"encoding/json"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

type signupUnverifiedEmailError struct{}

func (signupUnverifiedEmailError) Error() string { return "identity.oauth.signup_email_unverified" }

const signupRefusalPrefix = "identity-oauth-signup-refusal-v1\x00"

// This closed variant retains only the definitive reason. The same output AAD
// as successful preparation binds original browser/code intent, explicit signup
// policy, provider and generation; no email or provider token is retained.
// Only the mfa-required reason carries the verified user and the factor and
// policy generations the following MFA challenge re-locks; every other reason
// leaves them zero, so their encodings are unchanged.
type signupRefusalOutput struct {
	Schema        uint8
	Generation    uint64
	Reason        string
	User          identity.UserID `json:",omitempty"`
	FactorVersion uint64          `json:",omitempty"`
	PolicyVersion uint64          `json:",omitempty"`
	// Credential is the verified provider credential and its authority
	// epochs, which the MFA continuation binds for completion to fence.
	Credential oauthMFACredential `json:",omitzero"`
}

// oauthMFACredential is the mfa-required signin's provider credential.
type oauthMFACredential struct {
	ID                                                                           identity.CredentialID
	Version                                                                      uint64
	UserAuthorityVersion, IdentifierAuthorityVersion, CredentialAuthorityVersion uint64
}

func (c oauthMFACredential) valid() bool {
	return c.ID != "" && c.Version != 0 && c.UserAuthorityVersion != 0 && c.IdentifierAuthorityVersion != 0 && c.CredentialAuthorityVersion != 0
}

// valid reports whether the reason and its user-bearing fields agree.
func (o signupRefusalOutput) valid() bool {
	mfa := o.Reason == preparationRefusalMFA
	return mfa == (o.User != "") && mfa == (o.FactorVersion != 0) && mfa == (o.PolicyVersion != 0) && mfa == o.Credential.valid() && (mfa || o.Credential == oauthMFACredential{})
}

// The definite refusals this phase seals: an unverified signup mailbox, a
// direct token that failed verification, and an existing-account signin whose
// verified subject has no admissible account or whose user has MFA factors.
const (
	preparationRefusalSignupEmail = "email-unverified"
	preparationRefusalToken       = "token-refused"
	preparationRefusalAccount     = "account-refused"
	preparationRefusalFormPost    = "form-post-refused"
	// preparationRefusalMFA ends an existing-account signin whose verified
	// user has enrolled factors. It creates no session; the OAuth MFA
	// challenge that follows authenticates this sealed output.
	preparationRefusalMFA = "mfa-required"
)

func (p *signinCallbackPhase) refusalSelected(reason string) bool {
	if p == nil || p.service == nil {
		return false
	}
	switch reason {
	case preparationRefusalSignupEmail:
		return p.service.signup != nil && p.token == nil
	case preparationRefusalToken:
		return p.token != nil && p.flow.binding.Input.TokenMode
	case preparationRefusalAccount:
		// A preview handoff whose verified subject has no admissible account
		// is the same definite refusal; its cleanup erases nothing.
		return p.service.signup == nil
	case preparationRefusalFormPost:
		return p.preview == nil && p.request.Callback.FormPost() && p.flow.binding.Provider.ResponseMode == "form_post"
	case preparationRefusalMFA:
		return p.service.mfa != nil && p.service.signup == nil && p.preview == nil && p.mfaDeliverable
	}
	return false
}

func (p *signinCallbackPhase) sealPreparationRefusal(ctx context.Context, generation uint64, reason string) ([]byte, error) {
	return p.sealRefusalOutput(ctx, signupRefusalOutput{Schema: 1, Generation: generation, Reason: reason})
}

// sealMFARequired ends the signin of a verified user with enrolled factors.
func (p *signinCallbackPhase) sealMFARequired(ctx context.Context, generation uint64, account kernel.ProviderAccountAdmission, factorVersion, policyVersion uint64) ([]byte, error) {
	c := account.Credential
	if c.Credential.UserID != account.Account.UserID || c.Credential.Kind != identity.CredentialProvider {
		return nil, identity.ForbiddenError{}
	}
	credential := oauthMFACredential{ID: c.Credential.ID, Version: c.Credential.Version, UserAuthorityVersion: c.UserAuthorityVersion, IdentifierAuthorityVersion: c.IdentifierAuthorityVersion, CredentialAuthorityVersion: c.CredentialAuthorityVersion}
	return p.sealRefusalOutput(ctx, signupRefusalOutput{Schema: 1, Generation: generation, Reason: preparationRefusalMFA, User: account.Account.UserID, FactorVersion: factorVersion, PolicyVersion: policyVersion, Credential: credential})
}

func (p *signinCallbackPhase) sealRefusalOutput(ctx context.Context, output signupRefusalOutput) ([]byte, error) {
	if !p.refusalSelected(output.Reason) || !output.valid() {
		return nil, identity.ForbiddenError{}
	}
	generation := output.Generation
	aad, err := p.outputAAD(generation)
	if err != nil {
		return nil, err
	}
	plain, err := json.Marshal(output)
	if err != nil {
		return nil, err
	}
	defer clear(plain)
	wire, err := p.service.start.seal(ctx, aad, plain)
	if err != nil {
		return nil, err
	}
	return append([]byte(signupRefusalPrefix), wire...), nil
}

// RestoreOAuthSignupPreparationRefusal recognizes only exact encrypted signup
// or refused-token output, never normal signin or successful preparation. It performs
// no IO, exchange, freshness extension or session restoration.
func (p *signinCallbackPhase) RestoreOAuthSignupPreparationRefusal(ctx context.Context, original identity.Command, generation uint64, wire []byte) (bool, error) {
	if !bytes.HasPrefix(wire, []byte(signupRefusalPrefix)) {
		return false, nil
	}
	if ctx == nil || p == nil || p.service == nil || original != p.original || len(wire) > 8192 {
		return false, identity.ForbiddenError{}
	}
	aad, err := p.outputAAD(generation)
	if err != nil {
		return false, err
	}
	plain, err := p.service.start.open(ctx, aad, wire[len(signupRefusalPrefix):], 4096)
	if err != nil {
		return false, err
	}
	defer clear(plain)
	var output signupRefusalOutput
	if decodeRPOutput(plain, &output) != nil || output.Schema != 1 || output.Generation != generation || !p.refusalSelected(output.Reason) || !output.valid() {
		return false, identity.ForbiddenError{}
	}
	return true, nil
}

// openRefusalOutput authenticates retained sealed refusal output for this
// exact original signin and generation and returns it, without IO, exchange or
// renewal. Output that is not a refusal denies.
func (p *signinCallbackPhase) openRefusalOutput(ctx context.Context, generation uint64, wire []byte) (signupRefusalOutput, error) {
	if ctx == nil || p == nil || p.service == nil || !bytes.HasPrefix(wire, []byte(signupRefusalPrefix)) || len(wire) > 8192 {
		return signupRefusalOutput{}, identity.ForbiddenError{}
	}
	aad, err := p.outputAAD(generation)
	if err != nil {
		return signupRefusalOutput{}, err
	}
	plain, err := p.service.start.open(ctx, aad, wire[len(signupRefusalPrefix):], 4096)
	if err != nil {
		return signupRefusalOutput{}, err
	}
	defer clear(plain)
	var output signupRefusalOutput
	if decodeRPOutput(plain, &output) != nil || output.Schema != 1 || output.Generation != generation || !output.valid() {
		return signupRefusalOutput{}, identity.ForbiddenError{}
	}
	return output, nil
}

// CleanupOAuthSignupPreparationRefusal erases original state and PKCE custody
// only in the existing coordinator's fenced refusal transaction. It cannot
// create an identity, consume preauth, issue a session or close Work.
func (p *signinCallbackPhase) CleanupOAuthSignupPreparationRefusal(ctx context.Context, w kernel.Work) error {
	if !p.refusalSelected(preparationRefusalSignupEmail) && !p.refusalSelected(preparationRefusalToken) && !p.refusalSelected(preparationRefusalAccount) && !p.refusalSelected(preparationRefusalFormPost) && !p.refusalSelected(preparationRefusalMFA) {
		return identity.ForbiddenError{}
	}
	binding, feature, lifecycle, err := w.FeatureScope(p)
	original, _ := p.original.Feature()
	if err != nil || binding != original.Binding || feature != p.registration() || lifecycle != (kernel.LifecyclePlan{EventType: "session.created.v1"}) {
		return identity.ForbiddenError{}
	}
	if err := p.requireTransaction(ctx, w, signinRPActive); err != nil {
		return err
	}
	if p.preview != nil {
		// The locked active binding keeps its sealed proof until its
		// five-minute expiry: the journaled terminal refusal answers every
		// retry of its one callback command, so the proof is never opened
		// again, and the binding's shape has no refused state to record.
		return nil
	}
	b := p.flow.binding.Input.Binding
	n, err := w.Exec(ctx, `UPDATE `+rpQuotedSchema(p.service.start.config.Schema)+`.transactions SET version=2,secrets_erased_at=clock_timestamp(),pkce_ciphertext=NULL,state_proof_ciphertext=NULL WHERE tenant_id=$1 AND transaction_id=$2 AND operation='identity.oauth.signin-start' AND version=1 AND secrets_erased_at IS NULL`, string(b.TenantID), b.RecordID)
	if err != nil {
		return err
	}
	if n != 1 {
		return identity.ForbiddenError{}
	}
	return nil
}

// OAuthSigninMFARequired reports whether the authenticated refusal is the
// sealed mfa-required output, so its denial audit reads step_up_required. It
// binds the exact original command and generation and performs no IO.
func (p *signinCallbackPhase) OAuthSigninMFARequired(ctx context.Context, original identity.Command, generation uint64, wire []byte) (bool, error) {
	if p == nil || original != p.original {
		return false, identity.ForbiddenError{}
	}
	output, err := p.openRefusalOutput(ctx, generation, wire)
	if err != nil {
		return false, err
	}
	return output.Reason == preparationRefusalMFA, nil
}

var _ kernel.OAuthSigninMFARefusalContributor = (*signinCallbackPhase)(nil)
