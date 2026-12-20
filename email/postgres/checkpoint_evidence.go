package postgres

import (
	"context"
	"crypto/subtle"
	"errors"
	"math"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/email"
	"github.com/jackc/pgx/v5"
)

// Only immutable evidence decoding is shared; native admission and each fixed
// checkpoint table remain with their distinct closed operation owner.
func copyEmailCheckpointEvidenceKeys(current uint32, retained map[uint32]identity.LifecycleAcknowledgementEvidenceKey) (map[uint32]identity.LifecycleAcknowledgementEvidenceKey, error) {
	keys := make(map[uint32]identity.LifecycleAcknowledgementEvidenceKey, len(retained))
	for version, key := range retained {
		sample, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{CascadeID: "AQEBAQEBAQEBAQEBAQEBAQ", Generation: 1, ConsumerID: "identity/email", ContractVersion: 1, EventProfile: identity.LifecycleEventCanonicalEnvelopeV1, EventID: "AgICAgICAgICAgICAgICAg", EventSchemaMajor: 1, Status: identity.LifecycleAcknowledgementPending, LimitationCode: identity.LifecycleLimitationDependencyUnavailable}, key)
		if err != nil || version == 0 || sample.Record().EvidenceKeyVersion != version {
			return nil, email.InvalidLifecycleCheckpointError{}
		}
		keys[version] = key
	}
	if _, ok := keys[current]; !ok {
		return nil, email.InvalidLifecycleCheckpointError{}
	}
	return keys, nil
}

func readEmailCheckpointEvidence(ctx context.Context, row pgx.Row, c email.LifecycleCheckpointCommand, event string, expectedFingerprint [32]byte, keys map[uint32]identity.LifecycleAcknowledgementEvidenceKey) (email.LifecycleCheckpointResult, error) {
	var zero email.LifecycleCheckpointResult
	var command, version, epoch, policy, outcome string
	var contributor, keyVersion, count int64
	var fingerprint, digest, wire []byte
	var occurred time.Time
	err := row.Scan(&command, &version, &epoch, &policy, &contributor, &fingerprint, &digest, &count, &outcome, &occurred, &keyVersion, &wire)
	if errors.Is(err, pgx.ErrNoRows) {
		return zero, ErrLifecycleCheckpointAbsent
	}
	if err != nil {
		return zero, checkpointFailure(ctx, err)
	}
	if command != string(c.CommandID) || version != strconv.FormatUint(c.ExpectedVersion, 10) || epoch != strconv.FormatUint(c.PrivacyEpoch, 10) || policy != strconv.FormatUint(c.PolicyVersion, 10) || contributor != int64(c.ContributorVersion) || subtle.ConstantTimeCompare(fingerprint, expectedFingerprint[:]) != 1 || len(digest) != 32 || count < 0 || count > 128 || keyVersion < 1 || keyVersion > math.MaxUint32 {
		return zero, identity.ConflictError{}
	}
	key, ok := keys[uint32(keyVersion)]
	if !ok {
		return zero, identity.UnavailableError{}
	}
	ack, err := identity.ParseLifecycleAcknowledgementV1(wire, key)
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	record := ack.Record()
	expected := email.LifecycleCheckpointApplied
	if count == 0 {
		expected = email.LifecycleCheckpointNotApplicable
	}
	if outcome != string(expected) || record.CascadeID != c.SnapshotID || record.Generation != c.Generation || record.ConsumerID != "identity/email" || record.ContractVersion != c.ContributorVersion || record.EventProfile != identity.LifecycleEventKernelLifecycleSHA256V1 || record.EventID != event || record.EventSchemaMajor != 1 || record.EventSchemaMinor != 0 || record.CheckpointVersion != 1 || record.MutationVersion != 1 || string(record.Status) != outcome || record.OccurredAtMicroseconds != occurred.UnixMicro() || record.EvidenceKeyVersion != uint32(keyVersion) {
		return zero, identity.UnavailableError{}
	}
	result := email.LifecycleCheckpointResult{Command: c, Outcome: expected, RetiredCount: uint32(count), Acknowledgement: ack}
	copy(result.ContentDigest[:], digest)
	return result, nil
}
