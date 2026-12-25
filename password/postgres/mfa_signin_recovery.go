package passwordpostgres

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	password "github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	"github.com/jackc/pgx/v5"
)

// Original cookie and trusted provenance have already been checked by the
// public recovery owner. This path uses only its original password-free query;
// no comparison, signing, factor attempt, child delivery or session is performed.
func (s *SigninService) recoverMFASignin(ctx context.Context, r password.SigninRecoveryRequest, flow session.PreAuthTransaction, caller authorization.DecisionContext) (password.SigninResult, error) {
	q, _, _ := r.Recovery.Bindings()
	p := &signinMFAChallengePhase{service: s}
	c, _, err := s.mfaCoordinator(p)
	if err != nil {
		return password.SigninResult{}, err
	}
	receipt, receiptErr := c.RecoverFeatureCommand(ctx, q, caller)
	if receipt.Feature == nil {
		return password.SigninResult{}, receiptErr
	}
	spec, _ := flow.Bindings()
	if receipt.Feature.Operation != s.operation() || receipt.Binding.PolicyID != spec.Binding.Intent.PolicyID || receipt.Binding.PolicyVersion != spec.Binding.Intent.PolicyVersion || receipt.Binding.AnonymousFlowID != string(spec.Binding.ID) {
		return password.SigninResult{}, identity.ForbiddenError{}
	}
	out := password.SigninResult{State: auth.SignInStateRejected, Recovery: r.Recovery, Issuance: session.IssueResult{CommandID: q.CommandID, CommitOutcome: receipt.Outcome, RetryAfter: receipt.RetryAfter, Replayed: true}}
	if receipt.Outcome != identity.CommitOutcomeCommitted {
		return out, receiptErr
	}
	scope, record, present, err := c.QueryPasswordMFAChallenge(ctx, q, caller)
	if err != nil {
		return password.SigninResult{}, err
	}
	if !present || record.Binding != receipt.Binding || record.Outcome != receipt.Outcome {
		return password.SigninResult{}, identity.UnknownCommitError{CommandID: q.CommandID}
	}
	if err := s.requireMFASigninHistory(ctx, receipt.Binding, scope); err != nil {
		return password.SigninResult{}, err
	}
	// A slow retained read cannot keep an earlier disclosure grant alive.
	current, record, present, err := c.QueryPasswordMFAChallenge(ctx, q, caller)
	if err != nil {
		return password.SigninResult{}, err
	}
	if !present || current != scope || record.Binding != receipt.Binding || record.Outcome != receipt.Outcome {
		return password.SigninResult{}, identity.UnknownCommitError{CommandID: q.CommandID}
	}
	out.State = auth.SignInStateChallengeRequired
	out.Challenge = password.MFAChallengeResult{ID: scope.ID, Method: "totp", ExpiresAt: scope.ExpiresAt}
	return out, receiptErr
}

func (s *SigninService) requireMFASigninHistory(ctx context.Context, b identity.CommandBinding, scope kernel.MFAContinuationPlan) error {
	cmd, err := base64.RawURLEncoding.Strict().DecodeString(string(b.CommandID))
	if err != nil || len(cmd) != 16 {
		return password.ErrPasswordWork
	}
	var disposed bool
	var wire, digest []byte
	err = s.pool.Raw().QueryRow(ctx, readMFASigninHistorySQL, string(b.TenantID), cmd, string(scope.UserID), maximumSigninRecordBytes, string(b.CommandID), s.operation().OperationID).Scan(&disposed, &wire, &digest)
	defer func() { clear(wire); clear(digest) }()
	if err != nil || len(digest) != sha256.Size {
		return readerFailure(ctx)
	}
	// Only physical NULL selects historical verification. Oversized, empty,
	// malformed or unauthentic retained records still fail ordinary verification.
	// The default schema forbids NULL and never consults optional columns.
	if disposed {
		return s.requireDisposedMFASigninHistory(ctx, b, scope, cmd, [sha256.Size]byte(digest))
	}
	primary, sum, err := decodeMFASigninPrimary(wire, s.c.VerificationKeys, s.c.Issuer, s.c.Environment, auth.ProofID(b.CommandID), string(b.TenantID), string(scope.UserID))
	clear(primary.Signature)
	if err != nil || primary.Profile != s.mfaPrimaryProfile() || subtle.ConstantTimeCompare(digest, sum[:]) != 1 || !primary.Proof.IssuedAt.Equal(scope.IssuedAt) || !primary.Proof.ExpiresAt.Equal(scope.ExpiresAt) {
		return password.ErrPasswordWork
	}
	return nil
}

func (s *SigninService) requireDisposedMFASigninHistory(ctx context.Context, b identity.CommandBinding, scope kernel.MFAContinuationPlan, command []byte, digest [sha256.Size]byte) error {
	tx, err := s.pool.Raw().BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly, IsoLevel: pgx.RepeatableRead})
	if err != nil {
		return readerFailure(ctx)
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.WithoutCancel(ctx), s.repository.maximumDuration)
		defer stop()
		_ = tx.Rollback(cleanup)
	}()
	var present bool
	err = tx.QueryRow(ctx, readDisposedMFASigninHistorySQL, string(b.CommandID), string(b.TenantID), string(scope.UserID), command, b.OperationID, digest[:]).Scan(&present)
	if err != nil || !present {
		return readerFailure(ctx)
	}
	// This proves original association only. The caller still rechecks the
	// live original-cookie disclosure policy before returning challenge metadata.
	if err := mfapg.VerifyHistoricalPasswordContinuation(ctx, tx, b, scope, digest); err != nil {
		return readerFailure(ctx)
	}
	return identity.CallerCause(ctx)
}

const readMFASigninHistorySQL = `SELECT record IS NULL,CASE WHEN octet_length(record)<=$4 THEN record ELSE ''::bytea END,record_digest
 FROM identity_password.mfa_primary_records
 WHERE tenant_id=$1 AND purpose=$6 AND command_id=$2 AND user_id=$3 AND proof_id=$5`

// Verify the password marker against the exact frozen cascade generation and
// consumer contract. Current hold, aggregate state and active factors are not
// read here: they are writer or authentication gates, not historical evidence.
const readDisposedMFASigninHistorySQL = `SELECT EXISTS (
 SELECT 1 FROM identity_password.mfa_primary_records p
 JOIN identity.user_anonymize_cascades g ON (g.tenant_id,g.cascade_id,g.generation,g.user_id,g.retention_policy_version)
  =(p.tenant_id,p.erased_cascade_id,p.erased_generation,p.user_id,p.erased_retention_policy_version)
 JOIN identity.user_anonymize_consumers c ON (c.tenant_id,c.cascade_id,c.generation)
  =(g.tenant_id,g.cascade_id,g.generation)
 WHERE p.proof_id=$1 AND p.tenant_id=$2 AND p.user_id=$3 AND p.command_id=$4 AND p.purpose=$5
 AND p.record IS NULL AND p.record_digest=$6 AND c.consumer_id='identity/password'
 AND c.contract_version=p.erased_contract_version AND c.contract_fingerprint=p.erased_contract_fingerprint)`
