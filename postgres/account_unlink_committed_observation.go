package postgres

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// CommittedAccountUnlinkSource identifies one original unlink lifecycle binding.
// The native event owner supplies the exact canonical envelope digest, never a
// current account snapshot or a guessed social-link generation. These values
// select historical correlation only; they grant no execution or user authority.
type CommittedAccountUnlinkSource struct {
	TenantID                    identity.TenantID
	UserID                      identity.UserID
	AccountID                   identity.AccountID
	CommandID                   identity.CommandID
	BeforeVersion, AfterVersion uint64
	EventID                     string
	EventIndex                  uint16
	CanonicalSHA256             [32]byte
}

// ObserveCommittedAccountUnlink returns only the original local unlink receipt
// after its exact immutable lifecycle binding and committed native history agree.
// It performs one uncached primary point read, bounded by the earlier caller,
// repository or five-second deadline. Missing, retired, pending, foreign and
// inconsistent sources never return a receipt. It neither reads current account
// state nor grants execution, disclosure policy, provider revocation or cascade
// acknowledgement. Keep this low-level observer in trusted native composition;
// an event's correlation and a successful observation are not user authority.
func (r *Repository) ObserveCommittedAccountUnlink(ctx context.Context, source CommittedAccountUnlinkSource) (identity.AccountUnlinkReceipt, error) {
	if ctx == nil || r == nil || r.pool == nil || r.pool.Raw() == nil || r.maximumDuration <= 0 || !validCommittedAccountUnlinkSource(source) {
		return identity.AccountUnlinkReceipt{}, identity.InvalidInputError{Field: "committed_account_unlink_source"}
	}
	work, cancel := context.WithTimeout(ctx, min(r.maximumDuration, 5*time.Second))
	defer cancel()
	if err := work.Err(); err != nil {
		return identity.AccountUnlinkReceipt{}, readFailure(work, err)
	}
	command, _ := base64.RawURLEncoding.DecodeString(string(source.CommandID))
	var observed commandObservation
	err := observed.scan(r.pool.Raw().QueryRow(work, committedAccountUnlinkObservationSQL, command, string(source.TenantID), source.EventID, int32(source.EventIndex), source.CanonicalSHA256[:]).Scan)
	if errors.Is(err, pgx.ErrNoRows) {
		return identity.AccountUnlinkReceipt{}, identity.ForbiddenError{}
	}
	if err != nil {
		return identity.AccountUnlinkReceipt{}, readFailure(work, err)
	}
	if err := work.Err(); err != nil {
		return identity.AccountUnlinkReceipt{}, readFailure(work, err)
	}
	receipt, err := committedAccountUnlinkReceipt(source, observed)
	if ended := work.Err(); ended != nil {
		return identity.AccountUnlinkReceipt{}, readFailure(work, ended)
	}
	return receipt, err
}

func validCommittedAccountUnlinkSource(s CommittedAccountUnlinkSource) bool {
	if len(s.EventID) != 64 {
		return false
	}
	_, tenant := identity.ParseIdentifierID(string(s.TenantID))
	_, user := identity.ParseIdentifierID(string(s.UserID))
	_, account := identity.ParseAccountID(string(s.AccountID))
	_, command := identity.ParseCommandID(string(s.CommandID))
	event, err := hex.DecodeString(s.EventID)
	return tenant == nil && user == nil && account == nil && command == nil && s.BeforeVersion != 0 && s.BeforeVersion < ^uint64(0) &&
		s.AfterVersion == s.BeforeVersion+1 && err == nil && len(event) == 32 && hex.EncodeToString(event) == s.EventID && s.CanonicalSHA256 != ([32]byte{})
}

func committedAccountUnlinkReceipt(source CommittedAccountUnlinkSource, observed commandObservation) (identity.AccountUnlinkReceipt, error) {
	deny := func() (identity.AccountUnlinkReceipt, error) {
		return identity.AccountUnlinkReceipt{}, identity.ForbiddenError{}
	}
	if !validCommittedAccountUnlinkSource(source) || observed.state == nil || *observed.state != "committed" || observed.class == nil || *observed.class != "committed" {
		return deny()
	}
	query := identity.RecoveryQuery{CommandID: source.CommandID, TenantID: source.TenantID, UserID: source.UserID,
		ActorID: identity.ActorID(source.UserID), ActorKind: authorization.SubjectUser, OperationID: "identity.account.unlink", RecordID: string(source.AccountID)}
	binding, feature, err := commandObservationScope(query, observed, nil)
	if err != nil || feature != nil || !accountUnlinkBinding(binding) {
		return deny()
	}
	plan, _, err := observedCommandPlan(binding, nil, observed)
	if err != nil || plan.Lifecycle == nil || plan.Lifecycle.EventType != "social_provider.unlinked.v1" ||
		plan.Lifecycle.BeforeVersion != source.BeforeVersion || plan.Lifecycle.AfterVersion != source.AfterVersion ||
		plan.Lifecycle.EventIndex != source.EventIndex || lifecycleEventID(source.CommandID, source.EventIndex) != source.EventID {
		return deny()
	}
	result, err := commandReceipt(query, observed, nil)
	if err != nil || result.Outcome != identity.CommitOutcomeCommitted || result.Unlink == nil || result.Unlink.AccountID != source.AccountID ||
		result.Unlink.ExpectedAccountVersion != source.BeforeVersion || result.Unlink.TombstoneVersion != source.AfterVersion {
		return deny()
	}
	return *result.Unlink, nil
}

const committedAccountUnlinkObservationSQL = retainedCommandObservationSQL + `
 AND c.tenant_id=$2 AND c.purpose='identity.account.unlink'
 AND EXISTS(SELECT 1 FROM public.identity_outbox_bindings o
 WHERE o.tenant_id=c.tenant_id AND o.command_id=c.command_id AND o.effect_id=$3
 AND o.event_index=$4 AND o.canonical_sha256=$5)`
