package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

// Dispatch only between explicitly authenticated original-primary owners.
// Passkey subjects never acquire an invented email-recipient admission.
func (p *magicTOTPPhase) requirePrimary(ctx context.Context, w kernel.Work) error {
	if p.input.passkeyPrimary != nil {
		_, err := w.RequireMFAPasskeyCredential(ctx, p, p.input.passkeyPrimary.Credential)
		return err
	}
	if p.input.oauthPrimary != nil {
		_, err := w.RequireMFAOAuthCredential(ctx, p, p.input.oauthPrimary.Credential)
		return err
	}
	if err := w.RequireRecipient(ctx, p, p.input.recipient); err != nil {
		return err
	}
	if p.input.passwordPrimary != nil {
		credential, err := p.input.passwordCredential()
		if err != nil {
			return err
		}
		_, err = w.RequireRecipientCredential(ctx, p, p.input.recipient, credential)
		return err
	}
	return nil
}

func (p *magicTOTPPhase) requirePreparationPrimary(ctx context.Context, w kernel.Work, command identity.Command) error {
	if p.input.passkeyPrimary != nil {
		_, err := w.RequireMFAPasskeyPreparationCredential(ctx, p, command, p.input.passkeyPrimary.Credential)
		return err
	}
	if p.input.oauthPrimary != nil {
		_, err := w.RequireMFAOAuthPreparationCredential(ctx, p, command, p.input.oauthPrimary.Credential)
		return err
	}
	return p.requirePrimary(ctx, w)
}

func (p *magicTOTPPhase) requireAttemptPrimary(ctx context.Context, w kernel.MFATOTPAttemptWork) error {
	if p.input.passkeyPrimary != nil {
		_, err := w.RequirePasskeyCredential(ctx, p, p.input.passkeyPrimary.Credential)
		return err
	}
	if p.input.oauthPrimary != nil {
		_, err := w.RequireOAuthCredential(ctx, p, p.input.oauthPrimary.Credential)
		return err
	}
	if err := w.RequireRecipient(ctx, p, p.input.recipient); err != nil {
		return err
	}
	if p.input.passwordPrimary != nil {
		credential, err := p.input.passwordCredential()
		if err != nil {
			return err
		}
		_, err = w.RequireRecipientCredential(ctx, p, p.input.recipient, credential)
		return err
	}
	return nil
}

func (p *magicTOTPPhase) requireBrowser(ctx context.Context, w kernel.Work, command identity.Command, primary identity.CommandID) error {
	require := sessionpg.RequireMFAConsumedPreAuth
	if p.input.passkeyPrimary != nil {
		// Native passkey MFA leaves its original browser issued. The signed
		// child/primary reader authenticates provenance; this existing owner
		// fences the exact original issued record and expiry under Work locks.
		return sessionpg.RequirePreAuth(ctx, w, p.state.config.Session, p.input.flow)
	} else if p.input.oauthPrimary != nil {
		require = sessionpg.RequireMFAOAuthConsumedPreAuth
	} else if p.input.verificationPrimary != nil {
		require = sessionpg.RequireMFAVerificationConsumedPreAuth
	}
	return require(ctx, w, p, command, p.state.config.Session, p.input.flow, primary)
}

func (p *magicTOTPPhase) requireAttemptBrowser(ctx context.Context, w kernel.MFATOTPAttemptWork, primary identity.CommandID) error {
	require := sessionpg.RequireMFAConsumedPreAuthAttempt
	if p.input.passkeyPrimary != nil {
		return sessionpg.RequirePreAuth(ctx, w, p.state.config.Session, p.input.flow)
	} else if p.input.oauthPrimary != nil {
		require = sessionpg.RequireMFAOAuthConsumedPreAuthAttempt
	} else if p.input.verificationPrimary != nil {
		require = sessionpg.RequireMFAVerificationConsumedPreAuthAttempt
	}
	return require(ctx, w, p, p.state.config.Session, p.input.flow, primary)
}

func (p *magicTOTPPhase) passkeySessionAuthority(id, family string) (session.AuthoritySnapshot, error) {
	primary := p.input.passkeyPrimary.Primary
	v, err := primary.Authority.Bindings()
	if err != nil || primary.UserID != identity.UserID(p.input.scope.SubjectID) || primary.TenantID != p.input.scope.TenantID {
		return session.AuthoritySnapshot{}, identity.ForbiddenError{}
	}
	keys, err := sessionpg.SessionAuthorityKeys(primary.TenantID, primary.UserID, family, id)
	if err != nil {
		return session.AuthoritySnapshot{}, err
	}
	return session.NewAuthoritySnapshot(session.AuthoritySnapshotSpec{Global: v.Global, Tenant: v.Tenant, User: v.User, Identifier: v.Identifier, Credential: v.Credential, SessionFamily: session.AuthorityBinding{ScopeKey: keys.Family, Version: 1}, Session: session.AuthorityBinding{ScopeKey: keys.Session, Version: 1}, Authorization: v.Authorization, Factor: v.Factor, Passkey: v.Passkey})
}

// oauthSessionAuthority binds the session to the original OAuth signin's
// provider credential and directory epochs, the current policy and the
// continuation's factor epoch; Work fences each of them again.
func (p *magicTOTPPhase) oauthSessionAuthority(id, family string) (session.AuthoritySnapshot, error) {
	primary := p.input.oauthPrimary
	if primary.UserID != identity.UserID(p.input.scope.SubjectID) || primary.Credential.Credential.TenantID != p.input.scope.TenantID {
		return session.AuthoritySnapshot{}, identity.ForbiddenError{}
	}
	q := p.directoryAdmission().Query
	keys, err := kernel.KernelAuthorityKeys(q, primary.UserID)
	if err != nil {
		return session.AuthoritySnapshot{}, err
	}
	sessionKeys, err := sessionpg.SessionAuthorityKeys(q.TenantID, primary.UserID, family, id)
	if err != nil {
		return session.AuthoritySnapshot{}, err
	}
	policyKey, err := p.policyScope().Key()
	if err != nil {
		return session.AuthoritySnapshot{}, err
	}
	factorKey, err := mfapg.FactorAuthorityKey(q.TenantID, primary.UserID)
	if err != nil {
		return session.AuthoritySnapshot{}, err
	}
	bind := func(key string, version uint64) session.AuthorityBinding {
		return session.AuthorityBinding{ScopeKey: key, Version: version}
	}
	c := primary.Credential
	return session.NewAuthoritySnapshot(session.AuthoritySnapshotSpec{Global: bind(keys.Global, primary.GlobalVersion), Tenant: bind(keys.Tenant, primary.TenantVersion), User: bind(keys.User, c.UserAuthorityVersion), Identifier: bind(keys.Identifier, c.IdentifierAuthorityVersion), Credential: bind(keys.Credential, c.CredentialAuthorityVersion), SessionFamily: bind(sessionKeys.Family, 1), Session: bind(sessionKeys.Session, 1), Authorization: bind(policyKey, p.input.policy.Version), Factor: session.OptionalAuthorityBinding{Present: true, Binding: bind(factorKey, p.input.scope.FactorVersion)}})
}
