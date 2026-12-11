package postgres

import (
	"context"
	"encoding/base64"
	"fmt"
	"math"
	"strconv"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

// UserAnonymizeConsumerStatus identifies a required frozen owner contract.
// OwnerAppliedAt is nil when identity has not recorded an owner application.
// That does not establish whether native cleanup ran or removed anything.
type UserAnonymizeConsumerStatus struct {
	ID              string
	ContractVersion uint32
	OwnerAppliedAt  *time.Time
}

// UserAnonymizeStatus is a point-in-time view of an admitted pending cascade.
// It reports only the frozen required contracts and recorded owner applications,
// not per-consumer outcomes, deletion authority, or proof of terminal closure.
// ObservedAt and Deadline are primary PostgreSQL instants in UTC.
type UserAnonymizeStatus struct {
	CascadeID              identity.CascadeID
	Generation             uint64
	ManifestVersion        string
	RetentionPolicyVersion uint64
	State                  identity.RevocationStatus
	LegalHold              bool
	LegalHoldVersion       uint64
	Deadline               time.Time
	ObservedAt             time.Time
	DeadlineBreached       bool
	Consumers              []UserAnonymizeConsumerStatus
}

func (UserAnonymizeStatus) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.UserAnonymizeStatus(redacted)"))
}

// Status authorizes current disclosure through Recover for the exact original
// administrator command, then reads the pending cascade on the same primary.
// The caller must come from current backend authentication. Install the
// existing owner application history before selecting this operation. Status
// never changes the receipt, applies work, or marks a deadline as terminal.
func (s *UserAnonymizeService[Authentication]) Status(ctx context.Context, binding identity.CommandBinding, caller authorization.DecisionContext) (UserAnonymizeStatus, error) {
	if s == nil || s.owner == nil || ctx == nil {
		return UserAnonymizeStatus{}, coordinatorError()
	}
	c := s.owner.coordinator
	call, cancel := context.WithTimeout(ctx, c.maximumDuration)
	defer cancel()
	r, err := s.Recover(call, binding, caller)
	if err != nil {
		return UserAnonymizeStatus{}, err
	}
	if r.Outcome != identity.CommitOutcomeCommitted || r.UserAnonymize == nil || r.Validate() != nil {
		return UserAnonymizeStatus{}, identity.ConflictError{}
	}
	return s.readPendingStatus(call, r.Binding, *r.UserAnonymize)
}

// Resolve the exact owner and application window once. Without these bounded
// materializations sparse tenants can drive a new owner lookup for each of
// the 28 consumers, despite using the same primary snapshot and point keys.
const userAnonymizePendingStatusSQL = `WITH picked AS MATERIALIZED (
 SELECT c.tenant_id,c.cascade_id,c.generation,c.manifest_version,c.retention_policy_version,c.manifest_fingerprint,
 u.legal_hold,u.legal_hold_version,u.privacy_epoch,c.requested_at,c.deadline
 FROM identity.user_anonymize_cascades c JOIN identity.users u ON (u.tenant_id,u.user_id)=(c.tenant_id,c.user_id)
 WHERE c.tenant_id=$1 AND c.cascade_id=$2 AND c.generation=$3::text::numeric
 AND c.command_key=$4 AND c.user_id=$5 AND c.operation='identity.user.anonymize' AND c.state='pending'
 AND c.user_version=u.version AND c.authority_version=u.authority_version
 AND u.privacy_disposition='anonymization-pending' AND u.status IN ('suspended','banned')
 AND c.user_version=$6::text::numeric AND c.authority_version=$7::text::numeric AND c.privacy_epoch=$8::text::numeric
 AND c.legal_hold=$9 AND c.legal_hold_version=$10::text::numeric
), applied AS MATERIALIZED (
 SELECT a.consumer_id,a.applied_at,a.evidence_key_version,a.acknowledgement_digest
 FROM picked p JOIN identity.user_anonymize_consumer_applications a USING(tenant_id,cascade_id,generation)
)
 SELECT p.manifest_version,p.retention_policy_version::text,p.manifest_fingerprint,
 p.legal_hold,p.legal_hold_version::text,p.privacy_epoch::text,p.requested_at,p.deadline,pg_catalog.statement_timestamp(),
 m.ordinal,m.consumer_id,m.contract_version,m.contract_fingerprint,a.applied_at,a.evidence_key_version,a.acknowledgement_digest
 FROM picked p JOIN identity.user_anonymize_consumers m USING(tenant_id,cascade_id,generation)
 LEFT JOIN applied a ON a.consumer_id=m.consumer_id
 ORDER BY m.ordinal LIMIT $11`

func (s *UserAnonymizeService[Authentication]) readPendingStatus(ctx context.Context, b identity.CommandBinding, r identity.UserAnonymizeReceipt) (UserAnonymizeStatus, error) {
	var zero UserAnonymizeStatus
	command, err := base64.RawURLEncoding.Strict().DecodeString(string(b.CommandID))
	if err != nil || len(command) != 16 {
		return zero, identity.UnavailableError{}
	}
	ids := identity.UserAnonymizeConsumers()
	rows, err := s.owner.coordinator.pool.Raw().Query(ctx, userAnonymizePendingStatusSQL, string(b.TenantID), string(r.CascadeID),
		strconv.FormatUint(r.Generation, 10), command, string(b.UserID), strconv.FormatUint(r.UserVersion, 10), strconv.FormatUint(r.AuthorityVersion, 10),
		strconv.FormatUint(r.PrivacyEpoch, 10), r.LegalHold, strconv.FormatUint(r.LegalHoldVersion, 10), int32(len(ids)+1))
	if err != nil {
		return zero, readFailure(ctx, err)
	}
	defer rows.Close()
	status := UserAnonymizeStatus{CascadeID: r.CascadeID, Generation: r.Generation, ManifestVersion: r.ManifestVersion,
		RetentionPolicyVersion: r.RetentionPolicyVersion, State: identity.RevocationPending,
		Consumers: make([]UserAnonymizeConsumerStatus, 0, len(ids))}
	contracts := make(map[string]StatusConsumerContract, len(ids))
	for rows.Next() {
		var manifest, retention, holdVersion, epoch, id string
		var manifestDigest, contractDigest, evidence []byte
		var held bool
		var requested, deadline, observed time.Time
		var appliedAt *time.Time
		var evidenceVersion *int64
		var version int64
		var ordinal int16
		if err := rows.Scan(&manifest, &retention, &manifestDigest, &held, &holdVersion, &epoch, &requested, &deadline, &observed,
			&ordinal, &id, &version, &contractDigest, &appliedAt, &evidenceVersion, &evidence); err != nil {
			return zero, readFailure(ctx, err)
		}
		index := len(status.Consumers)
		if index >= len(ids) || int(ordinal) != index || id != ids[index] || version <= 0 || version > math.MaxUint32 || len(contractDigest) != 32 ||
			manifest != r.ManifestVersion || len(manifestDigest) != 32 || [32]byte(manifestDigest) != r.ConsumerManifestSHA256 ||
			retention != strconv.FormatUint(r.RetentionPolicyVersion, 10) || !postgresExactTime(requested) || !postgresExactTime(deadline) || !postgresExactTime(observed) || !deadline.After(requested) {
			return zero, identity.UnavailableError{}
		}
		hold, holdErr := strconv.ParseUint(holdVersion, 10, 64)
		privacy, privacyErr := strconv.ParseUint(epoch, 10, 64)
		if holdErr != nil || privacyErr != nil || hold < r.LegalHoldVersion || privacy < r.PrivacyEpoch ||
			!anonymizedExportHoldMatches(r.LegalHold, held, hold-r.LegalHoldVersion, privacy-r.PrivacyEpoch) {
			return zero, identity.ConflictError{}
		}
		if appliedAt != nil {
			if evidenceVersion == nil || *evidenceVersion <= 0 || *evidenceVersion > math.MaxUint32 || len(evidence) != 32 || [32]byte(evidence) == ([32]byte{}) ||
				!postgresExactTime(*appliedAt) || appliedAt.Before(requested) || appliedAt.After(observed) {
				return zero, identity.UnavailableError{}
			}
			utc := appliedAt.UTC()
			appliedAt = &utc
		} else if evidenceVersion != nil || evidence != nil {
			return zero, identity.UnavailableError{}
		}
		status.LegalHold, status.LegalHoldVersion = held, hold
		status.Deadline, status.ObservedAt = deadline.UTC(), observed.UTC()
		status.DeadlineBreached = !observed.Before(deadline)
		contracts[id] = StatusConsumerContract{Version: uint32(version), Fingerprint: [32]byte(contractDigest)}
		status.Consumers = append(status.Consumers, UserAnonymizeConsumerStatus{ID: id, ContractVersion: uint32(version), OwnerAppliedAt: appliedAt})
	}
	if err := rows.Err(); err != nil || ctx.Err() != nil {
		return zero, readFailure(ctx, err)
	}
	digest, err := UserAnonymizeConsumerManifestDigest(contracts)
	if err != nil || digest != r.ConsumerManifestSHA256 {
		return zero, identity.UnavailableError{}
	}
	return status, nil
}
