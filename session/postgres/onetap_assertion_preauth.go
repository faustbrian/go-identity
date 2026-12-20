package postgres

import (
	"context"
	"crypto/subtle"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

func assertionOneTapProvider(p session.PreAuthProviderBinding) bool {
	return p.Mode == session.PreAuthProviderCallback && p.ProviderVersion > 0 && len(p.ProviderID) >= 1 && len(p.ProviderID) <= 128 && visibleAdmissionText(p.ProviderID) && len(p.ClientID) >= 1 && len(p.ClientID) <= 1024 && visibleAdmissionText(p.ClientID)
}

// AssertionOneTapStartPreAuthField commits the complete original generic
// callback profile and browser custody. It grants no provider or flow authority.
func AssertionOneTapStartPreAuthField(record session.PreAuthTransaction) (identity.FeatureField, error) {
	bound, err := record.ProviderBindings()
	if err != nil || !assertionOneTapProvider(bound.Provider) || !validOneTapStartRecord(bound.Transaction, bound.Provider.Mode) {
		return identity.FeatureField{}, session.ErrInvalidPreAuthTransaction
	}
	digest, err := preAuthIssueRecordDigest(record)
	if err != nil {
		return identity.FeatureField{}, err
	}
	return identity.FeatureField{Name: oneTapStartPreAuthField, Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest[:]}}, nil
}

// StageAssertionOneTapStartPreAuth stages the exact original generic browser
// record inside its native owner's sole Work. No cookie is released here.
func StageAssertionOneTapStartPreAuth(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, c Config, record session.PreAuthTransaction, selected session.PreAuthProviderBinding) error {
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return err
	}
	b, feature, lifecycle, err := w.FeatureScope(owner)
	if err != nil || !isOneTapStartPreAuthScope(b, feature, lifecycle) || !assertionOneTapProvider(selected) {
		return session.ErrInvalidPreAuthTransaction
	}
	projection, err := selectedPreAuthProjection(record, selected)
	if err != nil || b.RecordID != string(projection.Binding.ID) || b.AnonymousFlowID != string(projection.Binding.ID) || b.TenantID != projection.Binding.Intent.TenantID || b.PolicyID != projection.Binding.Intent.PolicyID || b.PolicyVersion != projection.Binding.Intent.PolicyVersion {
		return session.ErrInvalidPreAuthTransaction
	}
	wanted, err := AssertionOneTapStartPreAuthField(record)
	if err != nil {
		return err
	}
	spec, ok := command.Feature()
	if !ok || spec.Operation != kernel.OneTapStartOperation() || spec.Binding != b {
		return session.ErrInvalidPreAuthTransaction
	}
	for _, field := range spec.Fields {
		if field.Name == wanted.Name && field.Value.Kind == wanted.Value.Kind && subtle.ConstantTimeCompare(field.Value.Bytes, wanted.Value.Bytes) == 1 {
			return stagePreAuthIssue(ctx, w, c, b, record, selected)
		}
	}
	return session.ErrInvalidPreAuthTransaction
}

// RequireAssertionOneTapPreAuth locks the exact selected generic browser flow
// against its original provider/client/mode and exclusive database deadline.
func RequireAssertionOneTapPreAuth[R SessionRows](ctx context.Context, q SessionQueryer[R], c Config, record session.PreAuthTransaction, selected session.PreAuthProviderBinding) error {
	if !assertionOneTapProvider(selected) {
		return identity.InvalidInputError{Field: "session_preauth_provider"}
	}
	return requireSelectedPreAuth(ctx, q, c, record, selected)
}

// ReserveAssertionOneTapPreAuth reserves only the original callback command in
// the caller's Work after native assertion/browser/capability admission.
func ReserveAssertionOneTapPreAuth[R SessionRows](ctx context.Context, q PreAuthWriter[R], c Config, record session.PreAuthTransaction, selected session.PreAuthProviderBinding, use PreAuthUse) error {
	if !assertionOneTapProvider(selected) {
		return identity.InvalidInputError{Field: "session_preauth_provider"}
	}
	return transitionSelectedPreAuth(ctx, q, c, record, use, preAuthTransitionSelection{provider: selected})
}

// FinalizeAssertionOneTapPreAuth consumes that exact reservation in the same
// transaction as the original account/session/capability effects.
func FinalizeAssertionOneTapPreAuth[R SessionRows](ctx context.Context, q PreAuthWriter[R], c Config, record session.PreAuthTransaction, selected session.PreAuthProviderBinding, use PreAuthUse) error {
	if !assertionOneTapProvider(selected) {
		return identity.InvalidInputError{Field: "session_preauth_provider"}
	}
	return transitionSelectedPreAuth(ctx, q, c, record, use, preAuthTransitionSelection{final: true, provider: selected})
}

func reserveSelectedOneTapPreAuth[R SessionRows](ctx context.Context, q PreAuthWriter[R], c Config, record session.PreAuthTransaction, selected session.PreAuthProviderBinding, use PreAuthUse) error {
	if oneTapPreAuthProvider(selected) {
		return ReserveProviderPreAuth(ctx, q, c, record, selected, use)
	}
	return ReserveAssertionOneTapPreAuth(ctx, q, c, record, selected, use)
}

func finalizeSelectedOneTapPreAuth[R SessionRows](ctx context.Context, q PreAuthWriter[R], c Config, record session.PreAuthTransaction, selected session.PreAuthProviderBinding, use PreAuthUse) error {
	if oneTapPreAuthProvider(selected) {
		return FinalizeProviderPreAuth(ctx, q, c, record, selected, use)
	}
	return FinalizeAssertionOneTapPreAuth(ctx, q, c, record, selected, use)
}
