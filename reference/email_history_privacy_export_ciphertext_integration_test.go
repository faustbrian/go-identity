//go:build integration

package reference_test

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"testing"
)

func emailHistoryRetainedEnvelopeDigest(t *testing.T, ctx context.Context, f liveStores, staged referenceStagedPrivacyExport) [32]byte {
	t.Helper()
	lease, valid := staged.Lease.Record()
	if !valid {
		t.Fatal("missing original email job custody")
	}
	rows, err := f.pool.Raw().Query(ctx, `SELECT ordinal,envelope FROM identity.privacy_export_fragments
 WHERE tenant_id=$1 AND user_id=$2 AND export_id=$3 AND contributor_id='identity/email'
 ORDER BY ordinal LIMIT 3`, string(lease.Job.TenantID), string(lease.Job.UserID), string(lease.Job.ExportID))
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	digest := sha256.New()
	count := 0
	for rows.Next() {
		var ordinal int32
		var envelope []byte
		if rows.Scan(&ordinal, &envelope) != nil || ordinal != int32(count) || count >= 2 || len(envelope) == 0 || len(envelope) > 1<<20 {
			clear(envelope)
			t.Fatal("original email fragment lost its exact bounded header/chunk framing")
		}
		var frame [8]byte
		binary.BigEndian.PutUint32(frame[:4], uint32(ordinal))
		binary.BigEndian.PutUint32(frame[4:], uint32(len(envelope)))
		_, _ = digest.Write(frame[:])
		_, _ = digest.Write(envelope)
		clear(envelope)
		count++
	}
	if rows.Err() != nil || count != 2 {
		t.Fatal("original email envelope was missing, partial or duplicated")
	}
	var result [32]byte
	_ = digest.Sum(result[:0])
	return result
}
