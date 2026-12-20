package postgres

import (
	"context"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	authoritypg "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/email"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	"github.com/faustbrian/go-identity/oauth"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// Only this explicit scalar projection enters encrypted native preparation.
// Account data already belongs to the command's exact account fields.
type signupStoredIdentity struct {
	EmailID, Canonical, Display, Normalization string
	NormalizationVersion                       uint32
	ValidUntil                                 time.Time
}

func (p *signinCallbackPhase) prospectiveSignup(verified oauth.ProviderIdentity, until time.Time) (kernel.OAuthSignupIntent, error) {
	deny := func() (kernel.OAuthSignupIntent, error) { return kernel.OAuthSignupIntent{}, identity.ForbiddenError{} }
	if p.service.signup == nil || p.preview != nil {
		return deny()
	}
	return prospectiveSignupIdentity(p.service.signup, p.request.TenantID, verified, until)
}

func prospectiveSignupIdentity(selected *signupState, tenant identity.TenantID, verified oauth.ProviderIdentity, until time.Time) (kernel.OAuthSignupIntent, error) {
	deny := func() (kernel.OAuthSignupIntent, error) { return kernel.OAuthSignupIntent{}, identity.ForbiddenError{} }
	if selected == nil {
		return deny()
	}
	var mailbox string
	var emailVerified bool
	var verificationPresent bool
	for _, claim := range (oauth.ExchangeResult{Identity: verified}).VerifiedOIDCClaims() {
		switch claim.Name() {
		case "email":
			value, ok := claim.StringValue()
			if !ok {
				return deny()
			}
			mailbox = value
		case "email_verified":
			value, ok := claim.BoolValue()
			if !ok {
				return deny()
			}
			emailVerified = value
			verificationPresent = true
		}
	}
	if mailbox != "" && verificationPresent && !emailVerified {
		return kernel.OAuthSignupIntent{}, signupUnverifiedEmailError{}
	}
	if mailbox == "" || !emailVerified {
		return deny()
	}
	address, err := selected.address.Parse(email.AddressInput(mailbox))
	if err != nil {
		return deny()
	}
	user, err := identity.NewSubjectID()
	if err != nil {
		return kernel.OAuthSignupIntent{}, err
	}
	account, err := identity.NewSubjectID()
	if err != nil {
		return kernel.OAuthSignupIntent{}, err
	}
	credential, err := identity.NewSubjectID()
	if err != nil {
		return kernel.OAuthSignupIntent{}, err
	}
	identifier, err := identity.NewSubjectID()
	if err != nil {
		return kernel.OAuthSignupIntent{}, err
	}
	canonical := address.Canonical().Record()
	result := kernel.OAuthSignupIntent{
		Account: kernel.ProviderAccountAdmission{
			Account: identity.Account{ID: identity.AccountID(account), TenantID: tenant, UserID: identity.UserID(user), Provider: verified.ProviderID(), Issuer: verified.Issuer(), Subject: verified.Subject(), Version: 1}, SocialLinkVersion: 1,
			Credential: kernel.CredentialAdmission{Credential: identity.CredentialRef{ID: identity.CredentialID(credential), TenantID: tenant, UserID: identity.UserID(user), Kind: identity.CredentialProvider, Owner: "identity/oauth", Version: 1}, UserAuthorityVersion: 1, IdentifierAuthorityVersion: 1, CredentialAuthorityVersion: 1},
		},
		Email:             identity.Identifier{ID: identity.IdentifierID(identifier), UserID: identity.UserID(user), Kind: identity.IdentifierEmail, CanonicalValue: canonical.Value, DisplayValue: address.Display(), Verified: true, Version: 1, NormalizationProfile: string(canonical.ProfileID), NormalizationVersion: canonical.ProfileVersion},
		ComparisonProfile: selected.comparison, PolicyVersion: selected.policy, ValidUntil: until,
	}
	if _, err := kernel.OAuthSignupIntentField(result); err != nil {
		return deny()
	}
	return result, nil
}

func storeSignupIdentity(intent *kernel.OAuthSignupIntent) *signupStoredIdentity {
	if intent == nil {
		return nil
	}
	mail := intent.Email
	return &signupStoredIdentity{EmailID: string(mail.ID), Canonical: mail.CanonicalValue, Display: mail.DisplayValue, Normalization: mail.NormalizationProfile, NormalizationVersion: mail.NormalizationVersion, ValidUntil: intent.ValidUntil}
}

func (p *signinCallbackPhase) restoreSignup(account kernel.ProviderAccountAdmission, stored *signupStoredIdentity) (*kernel.OAuthSignupIntent, error) {
	return restoreSignupIdentity(p.service.signup, account, stored)
}

func restoreSignupIdentity(selected *signupState, account kernel.ProviderAccountAdmission, stored *signupStoredIdentity) (*kernel.OAuthSignupIntent, error) {
	if stored == nil {
		if selected != nil {
			return nil, identity.ForbiddenError{}
		}
		return nil, nil
	}
	if selected == nil {
		return nil, identity.ForbiddenError{}
	}
	result := &kernel.OAuthSignupIntent{Account: account,
		Email:             identity.Identifier{ID: identity.IdentifierID(stored.EmailID), UserID: account.Account.UserID, Kind: identity.IdentifierEmail, CanonicalValue: stored.Canonical, DisplayValue: stored.Display, Verified: true, Version: 1, NormalizationProfile: stored.Normalization, NormalizationVersion: stored.NormalizationVersion},
		ComparisonProfile: selected.comparison, PolicyVersion: selected.policy, ValidUntil: stored.ValidUntil,
	}
	if _, err := kernel.OAuthSignupIntentField(*result); err != nil {
		return nil, err
	}
	return result, nil
}

func (p *signinCallbackPhase) applySignup(ctx context.Context, w kernel.Work, command identity.Command) error {
	if p.execution.signup == nil || p.service.signup == nil {
		return identity.ForbiddenError{}
	}
	user, err := p.service.signup.domain.Apply(ctx, w, p, command, *p.execution.signup)
	if err != nil {
		return err
	}
	if err := mfapg.InitializeOAuthSignup(ctx, w, p, command); err != nil {
		return err
	}
	policy, err := authoritypg.InitializeAuthority(ctx, w, authoritypg.AuthorityScope{TenantID: authorization.TenantID(user.TenantID), SubjectID: authorization.SubjectID(user.ID), PolicyNamespace: p.service.config.PolicyNamespace}, p.service.start.config.MaximumDuration)
	if err != nil {
		return err
	}
	if policy.Version != 1 {
		return identity.ForbiddenError{}
	}
	return nil
}

func minSignupDeadline(provider, state, readStarted time.Time) time.Time {
	until := provider
	if state.Before(until) {
		until = state
	}
	if readStarted.Add(20 * time.Second).Before(until) {
		until = readStarted.Add(20 * time.Second)
	}
	return until
}
