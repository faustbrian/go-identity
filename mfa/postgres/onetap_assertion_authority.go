package mfapostgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// RequireOneTapAssertionFactors retains the exact current known-empty factor
// fence for a startup-selected generic provider/issuer account. Missing, enrolled
// or stale authority denies. It initializes no factor row and grants no bypass,
// proof, session or renewed freshness. Propagate failure to abort the caller's Work.
func RequireOneTapAssertionFactors(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, provider, issuer string, expectedVersion uint64) (mfa.FactorAuthority, error) {
	if ctx == nil || owner == nil || expectedVersion == 0 {
		return mfa.FactorAuthority{}, invalidAuthority()
	}
	if err := identity.CallerCause(ctx); err != nil {
		return mfa.FactorAuthority{}, err
	}
	if _, err := w.RequireOneTapAssertionAccount(ctx, owner, command, provider, issuer); err != nil {
		return mfa.FactorAuthority{}, err
	}
	account, err := kernel.OneTapAssertionAccount(command, provider, issuer)
	if err != nil {
		return mfa.FactorAuthority{}, err
	}
	feature, _ := command.Feature()
	return readKnownEmptyFactors(ctx, w, feature.Binding, account.Account.UserID, expectedVersion)
}
