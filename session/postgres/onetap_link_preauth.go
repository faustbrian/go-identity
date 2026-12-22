package postgres

import (
	"context"
	"crypto/subtle"

	authorization "github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

// validOneTapLinkStartRecord admits only a signed-in link flow: the anonymous
// start shape plus an initiating subject. Matching that subject to a user is
// the caller's job, against its exact binding.
func validOneTapLinkStartRecord(p session.PreAuthTransactionSpec, mode session.PreAuthProviderMode) bool {
	return mode == session.PreAuthProviderCallback && p.Binding.Intent.InitiatingSubject != ([32]byte{}) && validOneTapStartShape(p, mode)
}

func oneTapLinkSubjectMatches(i session.PreAuthIntent, tenant identity.TenantID, user identity.UserID, flow identity.PreAuthTransactionID) bool {
	want := session.OneTapLinkSubjectCommitment(tenant, user, flow)
	return user != "" && subtle.ConstantTimeCompare(i.InitiatingSubject[:], want[:]) == 1
}

// OneTapLinkStartPreAuthField commits the complete original signed-in link
// flow, including its initiating subject. It grants no provider, flow or user
// authority.
func OneTapLinkStartPreAuthField(record session.PreAuthTransaction) (identity.FeatureField, error) {
	bound, err := record.ProviderBindings()
	if err != nil || !assertionOneTapProvider(bound.Provider) || !validOneTapLinkStartRecord(bound.Transaction, bound.Provider.Mode) {
		return identity.FeatureField{}, session.ErrInvalidPreAuthTransaction
	}
	digest, err := preAuthIssueRecordDigest(record)
	if err != nil {
		return identity.FeatureField{}, err
	}
	return identity.FeatureField{Name: oneTapStartPreAuthField, Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest[:]}}, nil
}

func isOneTapLinkStartPreAuthScope(b identity.CommandBinding, feature kernel.FeatureRegistration, lifecycle kernel.LifecyclePlan) bool {
	op := kernel.OneTapLinkStartOperation()
	return feature.Operation == op && b.ValidateFor(op) == nil && b.ActorKind == authorization.SubjectUser && b.UserID != "" &&
		string(b.ActorID) == string(b.UserID) && b.AnonymousFlowID == "" &&
		lifecycle == (kernel.LifecyclePlan{EventType: "session.preauth-issued.v1", AfterVersion: 1})
}

// StageOneTapLinkStartPreAuth stages the exact original signed-in link flow in
// its native owner's sole Work. The flow's initiating subject must commit to
// the binding's own tenant, user and flow. No cookie is released here and no
// user is authenticated; the owner proves the session separately.
func StageOneTapLinkStartPreAuth(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, c Config, record session.PreAuthTransaction, selected session.PreAuthProviderBinding) error {
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return err
	}
	b, feature, lifecycle, err := w.FeatureScope(owner)
	if err != nil || !isOneTapLinkStartPreAuthScope(b, feature, lifecycle) {
		return session.ErrInvalidPreAuthTransaction
	}
	return stageOneTapLinkStartPreAuth(ctx, w, b, command, c, record, selected)
}

// stageOneTapLinkStartPreAuth checks the exact link flow against an already
// scoped binding and its command field, then stages it. Only
// StageOneTapLinkStartPreAuth derives that binding from the owner's Work.
func stageOneTapLinkStartPreAuth[R SessionRows](ctx context.Context, w PreAuthWriter[R], b identity.CommandBinding, command identity.Command, c Config,
	record session.PreAuthTransaction, selected session.PreAuthProviderBinding) error {
	if !assertionOneTapProvider(selected) {
		return session.ErrInvalidPreAuthTransaction
	}
	projection, err := selectedPreAuthProjection(record, selected)
	if err != nil || !validOneTapLinkStartRecord(projection, selected.Mode) || b.RecordID != string(projection.Binding.ID) ||
		b.TenantID != projection.Binding.Intent.TenantID || b.PolicyID != projection.Binding.Intent.PolicyID || b.PolicyVersion != projection.Binding.Intent.PolicyVersion ||
		!oneTapLinkSubjectMatches(projection.Binding.Intent, b.TenantID, b.UserID, projection.Binding.ID) {
		return session.ErrInvalidPreAuthTransaction
	}
	wanted, err := OneTapLinkStartPreAuthField(record)
	if err != nil {
		return err
	}
	spec, ok := command.Feature()
	if !ok || spec.Operation != kernel.OneTapLinkStartOperation() || spec.Binding != b {
		return session.ErrInvalidPreAuthTransaction
	}
	for _, field := range spec.Fields {
		if field.Name == wanted.Name && field.Value.Kind == wanted.Value.Kind && subtle.ConstantTimeCompare(field.Value.Bytes, wanted.Value.Bytes) == 1 {
			return stagePreAuthIssue(ctx, w, c, b, record, selected)
		}
	}
	return session.ErrInvalidPreAuthTransaction
}

// RecoverOneTapLinkStartPreAuth returns only exact historical storage evidence
// of a signed-in link start in its native owner's recovery invocation, for the
// binding's own user. The anonymous start's reader never admits this scope.
// The coordinator still owns the overall recovery outcome.
func RecoverOneTapLinkStartPreAuth(ctx context.Context, w kernel.RecoveryWork, owner kernel.FeatureExecutionContributor, c Config) (kernel.RecoveryStatus, error) {
	b, feature, lifecycle, err := w.FeatureScope(owner)
	if err != nil || !isOneTapLinkStartPreAuthScope(b, feature, lifecycle) {
		return kernel.RecoveryUnknown, session.ErrInvalidPreAuthTransaction
	}
	return readPreAuthIssueEvidence(ctx, w, c, b)
}

// The link callback is the initiating user's own: its command is the user,
// its record is the flow, and the flow's subject commits to both.
func validOneTapLinkPreAuthUse(use PreAuthUse, record session.PreAuthTransactionSpec) bool {
	command, binding := use.Command, record.Binding
	intent := binding.Intent
	return intent.Action == kernel.OneTapStartOperation().OperationID && command.ValidateFor(kernel.OneTapLinkCallbackOperation()) == nil &&
		command.ActorKind == authorization.SubjectUser && string(command.ActorID) == string(command.UserID) && command.AnonymousFlowID == "" &&
		command.RecordID == string(binding.ID) && command.TenantID == intent.TenantID && command.PolicyID == intent.PolicyID && command.PolicyVersion == intent.PolicyVersion &&
		oneTapLinkSubjectMatches(intent, command.TenantID, command.UserID, binding.ID) && use.Fingerprint != ([32]byte{}) && use.Generation != 0
}

// ReserveOneTapLinkPreAuth reserves the exact signed-in link flow for its own
// user's original callback command in the caller's Work, after native
// assertion, session and capability admission.
func ReserveOneTapLinkPreAuth[R SessionRows](ctx context.Context, q PreAuthWriter[R], c Config, record session.PreAuthTransaction, selected session.PreAuthProviderBinding, use PreAuthUse) error {
	if !assertionOneTapProvider(selected) {
		return identity.InvalidInputError{Field: "session_preauth_provider"}
	}
	return transitionSelectedPreAuth(ctx, q, c, record, use, preAuthTransitionSelection{provider: selected, oneTapLink: true})
}

// FinalizeOneTapLinkPreAuth consumes that exact reservation in the same
// transaction as the original link and capability effects.
func FinalizeOneTapLinkPreAuth[R SessionRows](ctx context.Context, q PreAuthWriter[R], c Config, record session.PreAuthTransaction, selected session.PreAuthProviderBinding, use PreAuthUse) error {
	if !assertionOneTapProvider(selected) {
		return identity.InvalidInputError{Field: "session_preauth_provider"}
	}
	return transitionSelectedPreAuth(ctx, q, c, record, use, preAuthTransitionSelection{final: true, provider: selected, oneTapLink: true})
}
