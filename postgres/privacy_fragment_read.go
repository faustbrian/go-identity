package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

type privacyFragmentReader interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}

// Fetch one extra possible row to detect a trailing chunk. Tenant, subject,
// job, contributor and ordinal use the same primary-key prefix and sort order.
const selectPrivacyFragmentEnvelopesSQL = `SELECT ordinal,envelope FROM identity.privacy_export_fragments WHERE tenant_id=$1 AND user_id=$2 AND export_id=$3 AND contributor_id=$4 ORDER BY ordinal LIMIT 2050`

// readStagedPrivacyExportFragment opens an already authenticated retained
// snapshot. It is not a worker, session check or publication authority. The
// sink must be an encrypted unpublished artifact that the caller discards on
// any error: earlier authenticated chunks can precede a later invalid row.
func readStagedPrivacyExportFragment(ctx context.Context, q privacyFragmentReader, snapshot identity.PrivacyExportSnapshotV1, owner string, cipher *privacyExportFragmentCipher, maximumBytes uint64, sink io.Writer) (identity.PrivacyExportFragmentV1, error) {
	var zero identity.PrivacyExportFragmentV1
	if ctx == nil || q == nil || sink == nil || cipher == nil || !snapshot.Valid() || maximumBytes == 0 || maximumBytes > 1<<30 {
		return zero, identity.ErrInvalidPrivacyExportFragment
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return zero, identity.ErrInvalidPrivacyExportFragment
	}
	binding, selected := snapshot.Contributor(owner)
	if !selected || binding.ProjectionID != identity.PrivacyExportStagedSubjectV1 {
		return zero, identity.ErrInvalidPrivacyExportFragment
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	record := snapshot.Record()
	rows, err := q.Query(ctx, selectPrivacyFragmentEnvelopesSQL, string(record.TenantID), string(record.SubjectID), string(record.ExportID), owner)
	if err != nil {
		return zero, privacyFragmentReadFailure(ctx)
	}
	defer rows.Close()
	open := func(ordinal int32) ([]byte, error) {
		var found int32
		var wire []byte
		if !rows.Next() || rows.Scan(&found, &wire) != nil || found != ordinal {
			return nil, privacyFragmentReadFailure(ctx)
		}
		return cipher.open(ctx, record.Digest, owner, ordinal, wire)
	}
	encoded, err := open(0)
	if err != nil {
		return zero, err
	}
	header, valid := decodePrivacyFragmentHeader(encoded, maximumBytes)
	clear(encoded)
	if !valid {
		return zero, identity.ErrInvalidPrivacyExportFragment
	}

	digest := sha256.New()
	remaining := header.Length
	for i := int32(1); i <= header.Chunks; i++ {
		content, err := open(i)
		if err != nil {
			return zero, err
		}
		length := uint64(len(content))
		if length == 0 || length > remaining {
			clear(content)
			return zero, identity.ErrInvalidPrivacyExportFragment
		}
		_, _ = digest.Write(content)
		written, err := sink.Write(content)
		clear(content)
		if err != nil || uint64(written) != length {
			return zero, privacyFragmentReadFailure(ctx)
		}
		remaining -= length
	}
	var foundDigest [32]byte
	_ = digest.Sum(foundDigest[:0])
	if remaining != 0 || foundDigest != header.Digest || rows.Next() {
		return zero, identity.ErrInvalidPrivacyExportFragment
	}
	if rows.Err() != nil || ctx.Err() != nil {
		return zero, privacyFragmentReadFailure(ctx)
	}
	return privacyWorkerFragmentMetadata(record, binding, header), nil
}

func privacyWorkerFragmentMetadata(record identity.PrivacyExportSnapshotRecordV1, binding identity.PrivacyExportContributorBindingV1, header privacyFragmentHeader) identity.PrivacyExportFragmentV1 {
	return identity.PrivacyExportFragmentV1{
		ExportID: record.ExportID, TenantID: record.TenantID, SubjectID: record.SubjectID, CommandID: record.CommandID,
		PrivacyEpoch: record.PrivacyEpoch, EvidenceKeyVersion: record.EvidenceKeyVersion, SnapshotDigest: record.Digest,
		ContributorID: binding.ContributorID, ContractMajor: binding.ContractMajor, ContractMinor: binding.ContractMinor,
		ProjectionID: binding.ProjectionID, ScopeKeyDigest: binding.ScopeKeyDigest,
		RequestedCheckpoint: binding.Checkpoint, ObservedCheckpoint: binding.Checkpoint, SchemaMajor: 1,
		Classification: header.Classification, ContentLength: header.Length, ContentDigest: header.Digest,
	}
}

func decodePrivacyFragmentHeader(encoded []byte, maximumBytes uint64) (privacyFragmentHeader, bool) {
	var header privacyFragmentHeader
	if len(encoded) == 0 || len(encoded) > 1024 || json.Unmarshal(encoded, &header) != nil || !header.valid(maximumBytes) {
		return privacyFragmentHeader{}, false
	}
	canonical, err := json.Marshal(header)
	return header, err == nil && bytes.Equal(canonical, encoded)
}

func privacyFragmentReadFailure(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return identity.UnavailableError{}
}
