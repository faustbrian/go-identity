package postgres

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// ErrSSOPreAuthSweepOutcomeUnknown means the primary did not acknowledge the
// commit. Retry the original admitted scope without counting this attempt.
var ErrSSOPreAuthSweepOutcomeUnknown = errors.New("session/postgres: anonymization SSO pre-auth sweep outcome unknown")

// SSOPreAuthSweepState describes only SSO recovery browser records.
type SSOPreAuthSweepState string

const (
	// SSOPreAuthRemaining means another bounded batch is available.
	SSOPreAuthRemaining SSOPreAuthSweepState = "remaining"
	// SSOPreAuthDrained means no intact browser payload remains for this scope.
	SSOPreAuthDrained SSOPreAuthSweepState = "drained"
	// SSOPreAuthRetainedUnderHold does not read or count browser history.
	SSOPreAuthRetainedUnderHold SSOPreAuthSweepState = "retained-under-hold"
	// SSOPreAuthAwaitingCommit preserves unresolved or reserved records.
	SSOPreAuthAwaitingCommit SSOPreAuthSweepState = "awaiting-commit"
)

// SSOPreAuthSweepResult counts acknowledged payloads, not consumer completion.
type SSOPreAuthSweepResult struct {
	Removed int
	State   SSOPreAuthSweepState
}

// AnonymizedSSOPreAuthCleaner borrows the configured primary and starts no
// background work. Concurrent calls serialize on the admitted recipient.
type AnonymizedSSOPreAuthCleaner struct {
	repository *Repository
	config     Config
	selection  kernel.UserAnonymizeConsumerSelection
}

// NewAnonymizedSSOPreAuthCleaner selects the frozen session-consumer contract.
// Install the original issuance/redemption history, validated disposition,
// and concurrent recipient index before use. Do not select ordinary pre-auth.
func NewAnonymizedSSOPreAuthCleaner(pool *database.Pool, config Config, contract kernel.StatusConsumerContract, retentionVersion uint64) (*AnonymizedSSOPreAuthCleaner, error) {
	if contract.Version == 0 || contract.Fingerprint == ([32]byte{}) || retentionVersion == 0 {
		return nil, identity.InvalidInputError{Field: "session_anonymization_sso_preauth_retention"}
	}
	repository, err := NewRepository(pool, config)
	if err != nil {
		return nil, err
	}
	return &AnonymizedSSOPreAuthCleaner{repository: repository, config: config, selection: kernel.UserAnonymizeConsumerSelection{
		ID: "identity/session", Contract: contract, RetentionPolicyVersion: retentionVersion,
	}}, nil
}

// CheckReady verifies selected physical storage without reading browser data.
func (s *AnonymizedSSOPreAuthCleaner) CheckReady(ctx context.Context) error {
	if s == nil || s.repository == nil || ctx == nil {
		return identity.InvalidInputError{Field: "session_anonymization_sso_preauth_readiness"}
	}
	call, cancel := context.WithTimeout(ctx, s.repository.maximumDuration)
	defer cancel()
	return requireSSOPreAuthSweepStorage(call, s.repository.pool.Raw(), s.config.Schema)
}

// Sweep erases at most limit (1–32) browser payloads from this exact admitted
// recipient. Held records are not queried; pending and reserved records remain
// untouched. Issuance and one-use history, including original times, remain;
// drain neither acknowledges the session consumer nor completes anonymization.
func (s *AnonymizedSSOPreAuthCleaner) Sweep(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, limit int) (SSOPreAuthSweepResult, error) {
	var zero SSOPreAuthSweepResult
	if s == nil || s.repository == nil || ctx == nil || limit < 1 || limit > 32 {
		return zero, identity.InvalidInputError{Field: "session_anonymization_sso_preauth_sweep"}
	}
	call, cancel := context.WithTimeout(ctx, s.repository.maximumDuration)
	defer cancel()
	tx, err := s.repository.pool.Raw().BeginTx(call, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return zero, readError(call, err)
	}
	defer func() {
		release, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer stop()
		_ = tx.Rollback(release)
	}()
	work, err := kernel.LockUserAnonymizeSSORecoverySessions(call, tx, scope, s.selection)
	if err != nil {
		return zero, err
	}
	if work.Held() {
		if err := call.Err(); err != nil {
			return zero, readError(call, err)
		}
		return SSOPreAuthSweepResult{State: SSOPreAuthRetainedUnderHold}, nil
	}
	if err := requireSSOPreAuthSweepStorage(call, tx, s.config.Schema); err != nil {
		return zero, err
	}
	result, err := s.sweep(call, tx, work, scope, limit)
	if err != nil {
		return zero, err
	}
	if err := call.Err(); err != nil {
		return zero, readError(call, err)
	}
	if err := tx.Commit(call); err != nil || call.Err() != nil {
		return zero, ErrSSOPreAuthSweepOutcomeUnknown
	}
	return result, nil
}

func (s *AnonymizedSSOPreAuthCleaner) sweep(ctx context.Context, tx pgx.Tx, work kernel.UserAnonymizeSSORecoverySessionWork, scope kernel.UserAnonymizeCascadeScope, limit int) (SSOPreAuthSweepResult, error) {
	rows, err := tx.Query(ctx, ssoPreAuthSweepCandidatesSQL(s.config.Schema), string(scope.TenantID), string(scope.UserID), int32(limit+1)) // #nosec G115 -- Sweep checks the limit to 1..32.
	if err != nil {
		return SSOPreAuthSweepResult{}, readError(ctx, err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return SSOPreAuthSweepResult{}, readError(ctx, err)
	}
	result := SSOPreAuthSweepResult{State: SSOPreAuthDrained}
	if len(ids) > limit {
		result.State, ids = SSOPreAuthRemaining, ids[:limit]
	}
	for _, id := range ids {
		done, err := s.dispose(ctx, tx, work, scope, identity.PreAuthTransactionID(id))
		if err != nil {
			return SSOPreAuthSweepResult{}, err
		}
		if done {
			result.Removed++
		} else {
			result.State = SSOPreAuthAwaitingCommit
		}
	}
	return result, nil
}

func (s *AnonymizedSSOPreAuthCleaner) dispose(ctx context.Context, tx pgx.Tx, work kernel.UserAnonymizeSSORecoverySessionWork, scope kernel.UserAnonymizeCascadeScope, flow identity.PreAuthTransactionID) (bool, error) {
	var state string
	var useKey, useFingerprint, issueKey, issueRecord, issueBinding []byte
	var useGeneration *string
	if err := tx.QueryRow(ctx, ssoPreAuthSweepIssueSQL(s.config.Schema), string(scope.TenantID), string(flow)).Scan(
		&state, &useKey, &useFingerprint, &useGeneration, &issueKey, &issueRecord, &issueBinding); err != nil {
		return false, preAuthDispositionReadError(ctx)
	}
	record, err := ReadSSORecoveryPreAuth(ctx, tx, s.config, scope.TenantID, flow)
	if err != nil {
		return false, err
	}
	original, err := record.SSORecoveryBindings()
	if err != nil || original.Scope.RecipientID != scope.UserID || original.Transaction.Binding.ExpiresAt.Sub(original.Transaction.Binding.IssuedAt) != 5*time.Minute {
		return false, identity.UnavailableError{}
	}
	canonical, err := encodePreAuth(record)
	if err != nil {
		return false, identity.UnavailableError{}
	}
	defer clear(canonical)
	digest := sha256.Sum256(canonical)
	if len(issueKey) != 16 || subtle.ConstantTimeCompare(digest[:], issueRecord) != 1 {
		return false, identity.UnavailableError{}
	}
	issueID := identity.CommandID(base64.RawURLEncoding.EncodeToString(issueKey))
	intent := original.Transaction.Binding.Intent
	binding, err := work.CommittedSSOPreAuthIssue(ctx, issueID, flow, intent.PolicyID, intent.PolicyVersion)
	var pending identity.InProgressError
	if errors.As(err, &pending) && pending.CommandID == issueID {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	_, expected := preAuthIssueEvidence(binding, digest)
	if subtle.ConstantTimeCompare(issueBinding, expected[:]) != 1 {
		return false, identity.UnavailableError{}
	}
	switch state {
	case "issued":
		if len(useKey) != 0 || len(useFingerprint) != 0 || useGeneration != nil {
			return false, identity.UnavailableError{}
		}
	case "reserved":
		return false, nil
	case "consumed":
		if len(useKey) != 16 || len(useFingerprint) != 32 || [32]byte(useFingerprint) == ([32]byte{}) || useGeneration == nil {
			return false, identity.UnavailableError{}
		}
		if generation, err := strconv.ParseUint(*useGeneration, 10, 64); err != nil || generation == 0 || strconv.FormatUint(generation, 10) != *useGeneration {
			return false, identity.UnavailableError{}
		}
		consumeID := identity.CommandID(base64.RawURLEncoding.EncodeToString(useKey))
		err := s.requireCommittedConsume(ctx, tx, work, scope, original, consumeID)
		if errors.As(err, &pending) && pending.CommandID == consumeID {
			return false, nil
		}
		if err != nil {
			return false, err
		}
	default:
		return false, identity.UnavailableError{}
	}
	profile := ssoRecoveryPreAuthProfileDigest(scope.TenantID, flow, intent, digest)
	tag, err := tx.Exec(ctx, ssoPreAuthSweepDisposeSQL(s.config.Schema), string(scope.TenantID), string(flow), state, canonical,
		string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10), digest[:], profile[:])
	if err != nil {
		return false, readError(ctx, err)
	}
	if tag.RowsAffected() != 1 {
		return false, identity.ConflictError{}
	}
	return true, nil
}

func (s *AnonymizedSSOPreAuthCleaner) requireCommittedConsume(ctx context.Context, tx pgx.Tx, work kernel.UserAnonymizeSSORecoverySessionWork,
	scope kernel.UserAnonymizeCascadeScope, original session.SSORecoveryPreAuthTransactionSpec, consumeID identity.CommandID) error {
	browser := original.Transaction.Binding
	var sessionID, consume, organization, recipient, capability, policy, browserExpiry, capExpiry string
	if err := tx.QueryRow(ctx, ssoPreAuthSweepConsumeSQL(s.config.Schema), string(scope.TenantID), string(browser.ID)).Scan(
		&sessionID, &organization, &recipient, &consume, &capability, &policy, &browserExpiry, &capExpiry); err != nil {
		return preAuthDispositionReadError(ctx)
	}
	expires, err := time.Parse(storedTimeLayout, capExpiry)
	if err != nil || expires.UTC().Format(storedTimeLayout) != capExpiry || consume != string(consumeID) ||
		organization != original.Scope.OrganizationID || recipient != string(scope.UserID) || capability != original.Scope.CapabilityID ||
		policy != strconv.FormatUint(original.Scope.PolicyVersion, 10) || browserExpiry != browser.ExpiresAt.Format(storedTimeLayout) {
		return identity.UnavailableError{}
	}
	return work.RequireCommittedConsume(ctx, kernel.UserAnonymizeSSORecoverySessionMatch{OrganizationID: organization, ConsumeCommandID: consumeID,
		SessionID: identity.CommandID(sessionID), PreAuthID: browser.ID, CapabilityID: capability, PolicyVersion: original.Scope.PolicyVersion, CapabilityExpiresAt: expires})
}
