package postgres

import (
	"context"

	"github.com/faustbrian/go-authorization/v3"
	authoritypg "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func (p *oneTapCallbackPhase) applyOneTapSignup(ctx context.Context, w kernel.Work, command identity.Command) error {
	if p.execution.signup == nil || p.service.signup == nil || p.service.start.credentialProfile != oneTapSignedAssertion {
		return identity.ForbiddenError{}
	}
	user, err := p.service.signup.domain.ApplyOneTap(ctx, w, p, command, *p.execution.signup)
	if err != nil {
		return err
	}
	if err := mfapg.InitializeOneTapSignup(ctx, w, p, command); err != nil {
		return err
	}
	policy, err := authoritypg.InitializeAuthority(ctx, w, authoritypg.AuthorityScope{TenantID: authorization.TenantID(user.TenantID), SubjectID: authorization.SubjectID(user.ID), PolicyNamespace: p.service.config.PolicyNamespace}, p.service.start.config().MaximumDuration)
	if err != nil {
		return err
	}
	if policy.Version != 1 {
		return identity.ForbiddenError{}
	}
	return nil
}
