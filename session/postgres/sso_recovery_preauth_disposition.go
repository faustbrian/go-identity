package postgres

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// The irreversible marker preserves equality with the original selected
// browser profile without retaining an origin or restoring a usable flow.
// Bind it to this exact record and flow so commitments cannot be substituted.
func ssoRecoveryPreAuthProfileDigest(tenant identity.TenantID, flow identity.PreAuthTransactionID, intent session.PreAuthIntent, record [32]byte) [32]byte {
	input, _ := json.Marshal(struct {
		Tenant                   identity.TenantID
		Flow                     identity.PreAuthTransactionID
		Purpose                  session.PreAuthPurpose
		Action, Origin, Callback string
		PolicyID                 string
		PolicyVersion            uint64
		Record                   [32]byte
	}{tenant, flow, intent.Purpose, intent.Action, intent.Origin, intent.CallbackURL, intent.PolicyID, intent.PolicyVersion, record})
	defer clear(input)
	return sha256.Sum256(append([]byte("identity-session-sso-browser-disposition-v1\x00"), input...))
}

func (e *PreAuthIssueExecutor) recoverDisposedSSOPreAuthIssue(ctx context.Context, q identity.RecoveryQuery, caller identity.CommandBinding) (identity.CommandResult, error) {
	native := e.owned.native
	if _, err := identity.ParseCommandID(string(q.CommandID)); err != nil {
		return identity.CommandResult{}, identity.InvalidInputError{Field: "command_id"}
	}
	id, _ := base64.RawURLEncoding.Strict().DecodeString(string(q.CommandID))
	var marker disposedSSOPreAuthIssue
	err := native.pool.Raw().QueryRow(ctx, disposedSSOPreAuthIssueSQL(native.schema), string(q.TenantID), q.AnonymousFlowID, id).Scan(
		&marker.cascade, &marker.generation, &marker.issued, &marker.expires, &marker.record, &marker.profile, &marker.issuanceRecord, &marker.issuanceBinding)
	if err != nil {
		// An older schema has no disposition columns. It must not cause a
		// missing marker or an unavailable original record to imply noncommit.
		return identity.CommandResult{}, preAuthDispositionReadError(ctx)
	}
	if err := marker.requireProfile(q, native.preAuthIssue); err != nil {
		return identity.CommandResult{}, err
	}
	// This lookup only admits an already committed journal. The coordinator
	// still verifies current disclosure authority and the canonical receipt.
	receipt, err := e.owned.coordinator.RecoverFeatureCommand(ctx, q, e.preAuthCaller(caller))
	if err != nil {
		return identity.CommandResult{}, err
	}
	if !marker.matchesReceipt(caller, receipt) {
		return identity.CommandResult{}, identity.UnavailableError{}
	}
	return receipt, nil
}

// Every join uses an existing exact key: the flow PK, issuance PK and journal
// PK. Neither a pending journal nor a merely absent flow enters this path.
func disposedSSOPreAuthIssueSQL(schema string) string {
	return `SELECT p.disposal_cascade_id,p.disposal_generation::text,p.issued_at,p.expires_at,p.disposal_record_sha256,p.disposal_profile_sha256,i.record_digest,i.binding_digest
 FROM ` + schema + `.preauth_transactions p
 JOIN ` + schema + `.preauth_issuances i ON i.tenant_id=p.tenant_id AND i.flow_id=p.flow_id
 JOIN identity.commands c ON c.tenant_id=i.tenant_id AND c.purpose=i.purpose AND c.command_id=i.command_id
 WHERE p.tenant_id=$1 AND p.flow_id=$2 AND p.record IS NULL AND p.state IN ('issued','consumed')
  AND i.command_id=$3 AND i.purpose='identity.session.preauth-issue' AND c.state='committed'`
}

type disposedSSOPreAuthIssue struct {
	cascade, generation, issued, expires             string
	record, profile, issuanceRecord, issuanceBinding []byte
}

func (d disposedSSOPreAuthIssue) requireProfile(q identity.RecoveryQuery, p *preAuthIssueProfile) error {
	_, cascadeErr := identity.ParseCascadeID(d.cascade)
	generation, generationErr := strconv.ParseUint(d.generation, 10, 64)
	issued, issuedErr := time.Parse(storedTimeLayout, d.issued)
	expires, expiresErr := time.Parse(storedTimeLayout, d.expires)
	if p == nil || !p.recovery || cascadeErr != nil || generationErr != nil || generation == 0 || strconv.FormatUint(generation, 10) != d.generation ||
		issuedErr != nil || expiresErr != nil || issued.UTC().Format(storedTimeLayout) != d.issued || expires.UTC().Format(storedTimeLayout) != d.expires || expires.Sub(issued) != 5*time.Minute ||
		len(d.record) != 32 || [32]byte(d.record) == ([32]byte{}) || len(d.profile) != 32 || [32]byte(d.profile) == ([32]byte{}) ||
		len(d.issuanceBinding) != 32 || [32]byte(d.issuanceBinding) == ([32]byte{}) || subtle.ConstantTimeCompare(d.record, d.issuanceRecord) != 1 {
		return identity.UnavailableError{}
	}
	intent := session.PreAuthIntent{Purpose: p.purpose, Action: p.action, Origin: p.origin, CallbackURL: p.callback, PolicyID: p.policy, PolicyVersion: p.version}
	expected := ssoRecoveryPreAuthProfileDigest(q.TenantID, identity.PreAuthTransactionID(q.AnonymousFlowID), intent, [32]byte(d.record))
	if subtle.ConstantTimeCompare(d.profile, expected[:]) != 1 {
		return identity.ForbiddenError{}
	}
	return nil
}

func (d disposedSSOPreAuthIssue) matchesReceipt(caller identity.CommandBinding, receipt identity.CommandResult) bool {
	binding := receipt.Binding
	if len(d.record) != 32 || receipt.Outcome != identity.CommitOutcomeCommitted || receipt.Feature == nil || receipt.Validate() != nil ||
		receipt.Feature.Operation != preAuthIssueOperation() || receipt.Feature.BeforeVersion != 0 || receipt.Feature.AfterVersion != 1 ||
		binding.CommandID != caller.CommandID || binding.TenantID != caller.TenantID || binding.UserID != "" ||
		binding.AnonymousFlowID != caller.AnonymousFlowID || binding.RecordID != caller.RecordID || binding.ActorID != caller.ActorID ||
		binding.ActorKind != caller.ActorKind || binding.OperationID != caller.OperationID || binding.PolicyID != caller.PolicyID || binding.PolicyVersion != caller.PolicyVersion {
		return false
	}
	_, expected := preAuthIssueEvidence(binding, [32]byte(d.record))
	return subtle.ConstantTimeCompare(d.issuanceBinding, expected[:]) == 1
}

func preAuthDispositionReadError(ctx context.Context) error {
	if err := identity.CallerCause(ctx); err != nil {
		return readError(ctx, err)
	}
	return identity.UnavailableError{}
}
