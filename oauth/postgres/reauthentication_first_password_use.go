package postgres

import (
	"context"
	"time"

	bearerauth "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

type oauthFirstPasswordWork struct{ kernel.Work }

func (w oauthFirstPasswordWork) Query(ctx context.Context, query string, args ...any) (oauthReauthenticationConsumptionRows, error) {
	return w.Work.Query(ctx, query, args...)
}

// ConsumeFirstPasswordProof consumes the original signed OAuth proof only
// inside the registered password owner's protected Apply. It returns an
// invocation-local final checker, not a proof or a renewable authority lease.
// The checker must run in that command's commit phase. It retains no Work.
func (s *ReauthenticationService) ConsumeFirstPasswordProof(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, record auth.SignedReauthenticationRecord, csrf session.CSRFToken, origin string, maximumAge time.Duration) (func(context.Context, kernel.Work, kernel.FeatureExecutionContributor, identity.Command) error, error) {
	if !s.ready() || !s.config.RetainFirstPasswordOrigin || origin != s.config.Origin || maximumAge <= 0 || maximumAge > 24*time.Hour {
		return nil, identity.ForbiddenError{}
	}
	if err := w.RequireOAuthFirstPasswordProofApply(ctx, owner, command); err != nil {
		return nil, err
	}
	binding, feature, _, err := w.FeatureScope(owner)
	_, cookie, proof, ok := command.OAuthFirstPasswordCustody()
	if err != nil || feature != kernel.OAuthFirstPasswordRegistration() || !ok || !sameOAuthFirstPasswordProof(record.Proof, proof) || s.verifyRecord(record) != nil {
		return nil, identity.ForbiddenError{}
	}
	nativeWork := oauthFirstPasswordWork{w}
	transaction, observedAt, err := lockOAuthReauthenticationRecord(ctx, nativeWork, s.config.Schema, binding, record, maximumAge)
	if err != nil {
		return nil, err
	}
	retained, err := s.loadFirstPasswordOrigin(ctx, nativeWork, binding.TenantID, binding.UserID, transaction, identity.CommandID(proof.Proof.ID))
	if err != nil {
		return nil, err
	}
	checkedAt, err := s.checkFirstPasswordSource(ctx, w, owner, command, cookie, csrf, record, retained, observedAt, maximumAge)
	if err != nil {
		return nil, err
	}
	if err := markLockedOAuthReauthenticationRecord(ctx, nativeWork, s.config.Schema, binding, record, transaction, checkedAt); err != nil {
		return nil, err
	}
	return func(ctx context.Context, current kernel.Work, participant kernel.FeatureExecutionContributor, original identity.Command) error {
		if original != command {
			return identity.ForbiddenError{}
		}
		if err := current.RequireOAuthFirstPasswordProofCommit(ctx, participant, original); err != nil {
			return err
		}
		_, err := s.checkFirstPasswordSource(ctx, current, participant, original, cookie, csrf, record, retained, observedAt, maximumAge)
		return err
	}, nil
}

func (s *ReauthenticationService) checkFirstPasswordSource(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, cookie bearerauth.BearerCredential, csrf session.CSRFToken, record auth.SignedReauthenticationRecord, retained reauthenticationBinding, observedAt time.Time, maximumAge time.Duration) (time.Time, error) {
	credential := retained.Input.Account.Credential.Credential
	proof := record.Proof
	if retained.CallbackCommandID != identity.CommandID(proof.Proof.ID) || record.CredentialID != string(credential.ID) || record.CredentialVersion != credential.Version || reauthenticatedBeforeStart(proof.Proof.IssuedAt, retained.Input.Started) || proof.Proof.ExpiresAt.After(retained.ExpiresAt) {
		return time.Time{}, identity.ForbiddenError{}
	}
	original, err := s.checkOriginalSessionAuthority(ctx, w, owner, retained.Input, cookie, csrf)
	if err != nil {
		return time.Time{}, err
	}
	if err := mfapg.RequireOAuthFirstPasswordFactors(ctx, w, owner, command, original); err != nil {
		return time.Time{}, err
	}
	if err := s.checkOriginalProviderAuthority(ctx, w, retained.Input); err != nil {
		return time.Time{}, err
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return time.Time{}, err
	}
	// The initiation observation bounded URL issuance, not the later proved
	// action. Re-admit current owners without renewing their original proof or
	// this transaction's first authoritative observation.
	if !currentOAuthFirstPasswordAuthority(proof, observedAt, now, maximumAge) {
		return time.Time{}, identity.ForbiddenError{}
	}
	return now, nil
}

func sameOAuthFirstPasswordProof(a, b auth.ReauthenticationProof) bool {
	a.Proof.IssuedAt, b.Proof.IssuedAt = a.Proof.IssuedAt.UTC(), b.Proof.IssuedAt.UTC()
	a.Proof.ExpiresAt, b.Proof.ExpiresAt = a.Proof.ExpiresAt.UTC(), b.Proof.ExpiresAt.UTC()
	return a == b
}

// freshOAuthFirstPasswordProof judges the proof on database time at
// identity.DeadlineInstant: its IssuedAt is the provider's authentication
// time, admitted on the application clock.
func freshOAuthFirstPasswordProof(proof auth.ReauthenticationProof, now time.Time, maximumAge time.Duration) bool {
	at, err := identity.DeadlineInstant(now, proof.Proof.IssuedAt)
	return err == nil && at.Before(proof.Proof.ExpiresAt) && at.Sub(proof.Proof.IssuedAt) < maximumAge
}

func currentOAuthFirstPasswordAuthority(proof auth.ReauthenticationProof, observedAt, now time.Time, maximumAge time.Duration) bool {
	return !now.Before(observedAt) && now.Before(observedAt.Add(20*time.Second)) && freshOAuthFirstPasswordProof(proof, now, maximumAge)
}
