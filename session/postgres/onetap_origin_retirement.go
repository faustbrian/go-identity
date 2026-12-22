package postgres

import (
	"context"
	"encoding/base64"
	"strconv"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	"github.com/jackc/pgx/v5"
)

// RetireAssertionOneTapPreAuth consumes an exact original issued or reserved
// neutral One Tap flow inside its registered native retirement Apply. The native
// owner must first authenticate the committed provider-disable source, original
// sealed configuration/epoch and terminal callback capability, and propagate
// every error so the sole Work rolls back. Scalar correlations are not authority.
//
// The original record, cookie, RememberPolicy and issuance evidence remain
// unchanged. Expiry cannot strand cleanup and is not extended. Ownership on the
// consumed row identifies this retirement, never an authenticated callback.
// Already terminal, missing or substituted custody denies. This borrows Work,
// opens no transaction, emits no session and creates no separate checkpoint.
func RetireAssertionOneTapPreAuth(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, c Config,
	original identity.CommandBinding, record session.PreAuthTransaction, selected session.PreAuthProviderBinding) error {
	scope, err := w.OneTapOriginRetirementScope(ctx, owner, command)
	if err != nil {
		return err
	}
	return retireOneTapPreAuth(ctx, w, scope, c, original, record, selected)
}

// retireOneTapPreAuth runs the exact original CAS for an already derived
// native retirement scope. Only RetireAssertionOneTapPreAuth derives scope.
func retireOneTapPreAuth[R SessionRows](ctx context.Context, w PreAuthWriter[R], scope kernel.OneTapOriginRetirementScope, c Config,
	original identity.CommandBinding, record session.PreAuthTransaction, selected session.PreAuthProviderBinding) error {
	if err := validateOneTapRetirementPreAuth(scope, original, record, selected); err != nil {
		return err
	}
	bounded, cancel, projected, canonical, err := preAuthSelectedContext(ctx, w, c, record, selected)
	if err != nil {
		return err
	}
	defer cancel()
	defer clear(canonical)
	digest, err := preAuthIssueRecordDigest(record)
	if err != nil {
		return err
	}
	issuedCommand, evidence := preAuthIssueEvidence(original, digest)
	retirementCommand, err := base64.RawURLEncoding.Strict().DecodeString(string(scope.RetirementCommand.CommandID))
	if err != nil {
		return identity.ForbiddenError{}
	}
	count, err := w.Exec(bounded, oneTapPreAuthRetirementSQL(pgx.Identifier{c.Schema}.Sanitize()),
		string(scope.TenantID), string(scope.FlowID), canonical, strconv.FormatUint(projected.Version, 10),
		issuedCommand, digest[:], evidence[:], retirementCommand, scope.Fingerprint[:], strconv.FormatUint(scope.ExecutionGeneration, 10))
	return preAuthWriteResult(bounded, count, err)
}

func validateOneTapRetirementPreAuth(scope kernel.OneTapOriginRetirementScope, original identity.CommandBinding, record session.PreAuthTransaction, selected session.PreAuthProviderBinding) error {
	bound, err := record.ProviderBindings()
	if err != nil || bound.Provider != selected || !assertionOneTapProvider(selected) || !validOneTapStartRecord(bound.Transaction, selected.Mode) ||
		original.ValidateFor(kernel.OneTapStartOperation()) != nil || original.ActorKind != authorization.SubjectServiceAccount || original.UserID != "" ||
		original.CommandID != scope.OriginCommandID || original.CorrelationID != string(original.CommandID) || original.TenantID != scope.TenantID ||
		original.AnonymousFlowID != string(scope.FlowID) || original.RecordID != string(scope.FlowID) ||
		scope.GrantPurpose != "identity.oauth.onetap-callback" || scope.Source.ProviderID != selected.ProviderID || scope.Source.ProviderVersion != selected.ProviderVersion {
		return identity.ForbiddenError{}
	}
	i := bound.Transaction.Binding.Intent
	if bound.Transaction.Binding.ID != scope.FlowID || i.TenantID != scope.TenantID || original.PolicyID != i.PolicyID || original.PolicyVersion != i.PolicyVersion {
		return identity.ForbiddenError{}
	}
	return nil
}

// The existing flow PK and issuance PK bound both sides of this single-row CAS.
// The retained issuance commitment proves the complete original Start binding
// and record. Only source-authorized retirement Work supplies terminal ownership.
func oneTapPreAuthRetirementSQL(schema string) string {
	return `UPDATE ` + schema + `.preauth_transactions p
 SET state='consumed',version=p.issued_version+2,command_id=$8,fingerprint=$9,generation=$10::numeric
 FROM ` + schema + `.preauth_issuances i
 WHERE p.tenant_id=$1 AND p.flow_id=$2 AND p.record=$3 AND p.issued_version=$4::numeric
 AND p.state IN ('issued','reserved') AND i.tenant_id=p.tenant_id AND i.flow_id=p.flow_id
 AND i.command_id=$5 AND i.purpose='identity.oauth.onetap-start' AND i.record_digest=$6 AND i.binding_digest=$7`
}
