package postgres

import (
	"time"

	identity "github.com/faustbrian/go-identity"
)

const oauthMFAChallengePurpose = "identity.oauth.mfa-challenge"

// OAuthMFAChallengeOperation selects the MFA challenge that follows an
// identity/oauth signin whose verified user has enrolled factors. The signin
// command (identity.oauth.callback) ends with a sealed mfa-required output
// and creates no session; this second command, under the same original
// browser flow, creates only the continuation and its identity.mfa.complete
// child. It never consumes provider state or creates a session. Its record is
// the sealed signin command, so the journal scope, plan fingerprint and
// recovery bind the origin; a callback replay derives the same challenge
// command ID, and the continuation's unique origin admits one per signin.
func OAuthMFAChallengeOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/oauth", OperationID: oauthMFAChallengePurpose, SchemaID: "oauth-mfa-challenge-v1", SchemaVersion: 1,
		RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectAnonymousFlow}
}

// OAuthMFAChallengeDescriptor identifies the native OAuth MFA challenge owner.
func OAuthMFAChallengeDescriptor() ContributorDescriptor {
	return ContributorDescriptor{Owner: "identity/oauth/postgres", ContractID: "identity.oauth.mfa-challenge", Version: 1}
}

// OAuthMFAChallengeContributor is the native owner of the challenge after an
// OAuth signin's sealed mfa-required output. Pure bounded validation must bind
// the original browser flow, that committed signin output, its verified user
// and the unchanged child scope. ApplyFeature rechecks current account,
// credential, policy and factor authority and persists the continuation and
// its child atomically in the sole Work, without a session. CheckFeatureCommit
// repeats the original-expiry and authority fences. Implementing this
// interface authenticates nothing by itself.
type OAuthMFAChallengeContributor interface {
	FeatureCommitContributor
	ValidateOAuthMFAChallenge(identity.Command, MFAContinuationPlan) error
}

func oauthMFAOperation(p CommandPlan) bool {
	return p.Feature != nil && p.Feature.Operation == OAuthMFAChallengeOperation() && p.Feature.Contributor == OAuthMFAChallengeDescriptor()
}

func validateOAuthMFAChallenge(owner FeatureExecutionContributor, command identity.Command, p CommandPlan) error {
	native, ok := owner.(OAuthMFAChallengeContributor)
	spec, feature := command.Feature()
	_, preauth := command.PreAuthCookie()
	_, code := command.OneTimeCode()
	_, recovery := command.RecoveryCode()
	_, session := command.SessionToken()
	if !ok || !feature || !preauth || code || recovery || session || p.Feature == nil || spec.Operation != p.Feature.Operation || !validOAuthMFAPlanMode(spec.Binding, p, true) {
		return invalidPlan()
	}
	return native.ValidateOAuthMFAChallenge(command, *p.MFAContinuation)
}

// OAuthMFAChallenge lends the frozen declaration only during its exact
// registered native owner's protected Apply. The copy grants no proof,
// issuance permission or renewed expiry; retained, foreign and closed Work,
// preparation, recovery and commit-check handles deny.
func (w Work) OAuthMFAChallenge(owner OAuthMFAChallengeContributor) (MFAContinuationPlan, error) {
	b, _, _, err := w.FeatureCommandIdentity(owner)
	if err != nil {
		return MFAContinuationPlan{}, invalidWork()
	}
	p := w.state.execution.reservation.plan
	if p.issuance == nil || !validOAuthMFAPlanMode(b, p.snapshot(), false) {
		return MFAContinuationPlan{}, invalidWork()
	}
	return *p.mfaContinuation, nil
}

// OAuthMFAChallenge returns the unchanged historical declaration only to its
// original registered recovery owner. Recovery also inspects expired pending
// journals, so this is not evidence of commitment.
func (w RecoveryWork) OAuthMFAChallenge(owner OAuthMFAChallengeContributor) (MFAContinuationPlan, error) {
	b, _, _, err := w.FeatureScope(owner)
	if err != nil || w.state.plan.issuance == nil || !validOAuthMFAPlanMode(b, w.state.plan.snapshot(), false) {
		return MFAContinuationPlan{}, invalidWork()
	}
	return *cloneMFAContinuationPlan(w.state.plan.mfaContinuation), nil
}

// The OAuth challenge is a closed profile of the existing journal. Like the
// password challenge it runs under the original anonymous browser flow with
// no selected user on the binding; unlike it, no primary is compared or
// consumed here, because the signin command already consumed provider state.
func validOAuthMFAPlanMode(b identity.CommandBinding, p CommandPlan, allowUngenerated bool) bool {
	m, i := p.MFAContinuation, p.CapabilityIssuance
	if _, err := identity.ParseCommandID(b.RecordID); err != nil || b.RecordID == string(b.CommandID) {
		return false
	}
	if m == nil || !oauthMFAOperation(p) || b.ValidateFor(OAuthMFAChallengeOperation()) != nil || b.UserID != "" || b.AnonymousFlowID == "" ||
		p.SubjectType != "authentication_attempt" || p.MFACompletion != nil || p.PasskeyRegistration != nil || p.OrganizationInvitationOrigin != nil ||
		p.MagicLinkRegistration != nil || p.MagicLinkRequestAcceptance || p.SignupAcceptance || p.Delivery != nil || p.RiskEvidence != nil || p.OTP != nil ||
		p.CaptchaEvidence != nil || p.CaptchaReplayReservation || p.IdentifierAdmission != nil || p.Capability != nil ||
		p.Lifecycle == nil || *p.Lifecycle != (LifecyclePlan{EventType: "mfa.challenge.created.v1", AfterVersion: 1}) || len(p.Contributors) == 0 ||
		(identity.User{ID: m.UserID, TenantID: b.TenantID, Status: identity.StatusActive, Version: 1}).Validate(b.TenantID) != nil || m.PolicyVersion == 0 || m.FactorVersion == 0 {
		return false
	}
	if allowUngenerated && ungeneratedMFAContinuation(m) {
		return i == nil && p.CommandCounters == nil
	}
	if _, err := identity.ParseCommandID(string(m.ID)); err != nil || m.ID == b.CommandID || string(m.ID) == b.RecordID {
		return false
	}
	if m.ScopeDigest == ([32]byte{}) || !postgresExactTime(m.IssuedAt) || !postgresExactTime(m.ExpiresAt) || m.IssuedAt.Nanosecond() != 0 || m.ExpiresAt.Nanosecond() != 0 ||
		m.IssuedAt.Unix() <= 0 || !m.ExpiresAt.After(m.IssuedAt) || m.ExpiresAt.Sub(m.IssuedAt) > 5*time.Minute {
		return false
	}
	if i == nil {
		return true
	}
	return validCapabilityIssuancePlan(i) && len(i.Grants) == 1 && i.RegistrationUserID == "" && i.ResetRecipientUserID == "" && i.MagicLinkRecipientUserID == "" &&
		i.MFAContinuationUserID == m.UserID && i.Grants[0].Purpose == "identity.mfa.complete" && i.Grants[0].CapabilityID == string(m.ID) &&
		i.Grants[0].ExpiresAt.Equal(m.ExpiresAt) && p.Contributors[len(p.Contributors)-1] == i.Contributor
}
