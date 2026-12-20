package postgres

import (
	"context"
	"encoding/base64"
	"fmt"
	"math"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

// OAuthAccountSelectionScope locates the original OAuth authorization and one
// actual native account-set selection. Locators and fingerprints are not
// authentication: the native session owner must fence both original members,
// container custody and its exact selection effect in this same Work.
type OAuthAccountSelectionScope struct {
	OriginalCommandID  identity.CommandID
	Source             identity.CommandBinding
	BeforeVersion      uint64
	AfterVersion       uint64
	RequestFingerprint [32]byte
}

func (OAuthAccountSelectionScope) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.OAuthAccountSelectionScope(redacted)"))
}
func (OAuthAccountSelectionScope) MarshalJSON() ([]byte, error) { return nil, invalidWork() }
func (OAuthAccountSelectionScope) MarshalText() ([]byte, error) { return nil, invalidWork() }

// OAuthAccountSelectionContributor is the selected native OAuth owner's pure
// frozen declaration. It performs no IO, callbacks or authority renewal. It
// never replaces ordinary feature, policy, source-session or deadline checks.
// Unselected operations return the zero scope and false.
type OAuthAccountSelectionContributor interface {
	FeatureExecutionContributor
	OAuthAccountSelectionScope() (OAuthAccountSelectionScope, bool)
}

func oauthAccountSelectionScopeMatches(b identity.CommandBinding, s OAuthAccountSelectionScope) bool {
	op := identity.OAuthAccountSelectionContinuationOperation()
	_, originalErr := identity.ParseCommandID(string(s.OriginalCommandID))
	source := SessionAccountSetSelectRegistration().Operation
	return b.ValidateFor(op) == nil && originalErr == nil && s.Source.ValidateFor(source) == nil &&
		b.CommandID != s.OriginalCommandID && b.CommandID != s.Source.CommandID && s.OriginalCommandID != s.Source.CommandID &&
		b.RecordID == string(s.OriginalCommandID) && b.ActorKind == authorization.SubjectUser && s.Source.ActorKind == authorization.SubjectUser &&
		b.TenantID == s.Source.TenantID && b.ActorID == s.Source.ActorID && b.UserID == s.Source.UserID &&
		s.BeforeVersion > 0 && s.BeforeVersion < math.MaxUint64 && s.AfterVersion == s.BeforeVersion+1 && s.RequestFingerprint != ([32]byte{})
}

// RequireOAuthAccountSelectionSource rechecks both original committed commands
// during the exact registered OAuth continuation participant's synchronous
// invocation. It does not acknowledge the selection from a public receipt or
// authorize an arbitrary subject. The native session owner must additionally
// require its opaque original-flow handoff and current member/container/effect
// fences before any local grant binding changes. Commit/closure stays with Work.
// Existing same-human OAuthContinuationHandoff is deliberately unchanged.
func (w Work) RequireOAuthAccountSelectionSource(ctx context.Context, owner OAuthAccountSelectionContributor, scope OAuthAccountSelectionScope) error {
	if err := w.usable(); err != nil {
		return err
	}
	if ctx == nil || owner == nil {
		return w.fail(w.state.ctx, invalidWork())
	}
	if err := ctx.Err(); err != nil {
		return w.fail(ctx, err)
	}
	binding, feature, _, err := w.FeatureScope(owner)
	if err != nil || feature != (FeatureRegistration{Contributor: ContributorDescriptor{Owner: "oauth-server/postgres", ContractID: "identity.oauth-server", Version: 1}, Operation: identity.OAuthAccountSelectionContinuationOperation()}) || !oauthAccountSelectionScopeMatches(binding, scope) {
		return w.fail(ctx, identity.ForbiddenError{})
	}
	declared, selected := owner.OAuthAccountSelectionScope()
	if !selected || declared != scope {
		return w.fail(ctx, identity.ForbiddenError{})
	}
	if err := w.requireOAuthSelectionCommittedCommand(ctx, scope.Source, SessionAccountSetSelectRegistration().Operation, scope.BeforeVersion, scope.AfterVersion); err != nil {
		return w.fail(ctx, err)
	}
	original := binding
	original.CommandID, original.CorrelationID = scope.OriginalCommandID, string(scope.OriginalCommandID)
	original.UserID = identity.UserID(binding.ActorID)
	original.OperationID, original.SchemaID = "identity.oauth-server.authorize", "identity.oauth-server.authorize.public-password-v1"
	operation := identity.FeatureOperation{Owner: "oauth-server", OperationID: original.OperationID, SchemaID: original.SchemaID, SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	if err := w.requireOAuthSelectionCommittedCommand(ctx, original, operation, 0, 1); err != nil {
		return w.fail(ctx, err)
	}
	return nil
}

func validOAuthAccountSelectionOwner(b identity.CommandBinding, owner FeatureExecutionContributor) bool {
	selected, ok := owner.(OAuthAccountSelectionContributor)
	if !ok {
		return false
	}
	scope, valid := selected.OAuthAccountSelectionScope()
	return valid && oauthAccountSelectionScopeMatches(b, scope)
}

func (w Work) requireOAuthSelectionCommittedCommand(ctx context.Context, expected identity.CommandBinding, operation identity.FeatureOperation, before, after uint64) error {
	id, err := base64.RawURLEncoding.DecodeString(string(expected.CommandID))
	if err != nil || expected.ValidateFor(operation) != nil {
		return identity.ForbiddenError{}
	}
	var locked []byte
	if err := w.state.tx.QueryRow(ctx, `SELECT command_id FROM identity.commands WHERE tenant_id=$1 AND purpose=$2 AND command_id=$3 AND state='committed' FOR SHARE`, string(expected.TenantID), expected.OperationID, id).Scan(&locked); err != nil {
		return readFailure(ctx, err)
	}
	query := identity.RecoveryQuery{CommandID: expected.CommandID, TenantID: expected.TenantID, UserID: expected.UserID, ActorID: expected.ActorID,
		ActorKind: expected.ActorKind, OperationID: expected.OperationID, RecordID: expected.RecordID, LinkMode: expected.LinkMode}
	observation, readErr := readRecoveryObservation(ctx, w.state.tx, id)
	receipt, receiptErr := commandReceipt(query, observation, readErr)
	if receiptErr != nil || receipt.Outcome != identity.CommitOutcomeCommitted || receipt.Binding != expected || receipt.Feature == nil || receipt.Feature.Operation != operation || receipt.Feature.BeforeVersion != before || receipt.Feature.AfterVersion != after {
		return identity.ForbiddenError{}
	}
	return nil
}
