//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"reflect"
	"runtime"
	"strconv"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
)

func TestReferencePostgresUserAnonymizationArchiveErasure(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("local archive erasure requires the supported filesystem fence")
	}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, userAnonymizationPayloads: true, anonymizeAccountMembers: true, anonymizeLastLogin: true, privacyArchiveHolds: true, privacyArchiveErasure: true,
	}, true)
}

func proveReferenceAnonymizedExportErasure(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, root *os.Root, artifact referenceLocalErasureArchive, admitted identity.CommandResult) {
	t.Helper()
	worker, err := features.PrivacyArchiveErasure()
	if err != nil || admitted.UserAnonymize == nil || admitted.UserAnonymize.LegalHold || admitted.UserAnonymize.LegalHoldVersion != 1 ||
		artifact.Job.UserID != admitted.Binding.UserID || artifact.Job.TenantID != admitted.Binding.TenantID || artifact.Generation == 0 {
		t.Fatal("missing selected worker or original never-held pending command and archive", err)
	}
	scope := kernel.UserAnonymizeExportScope{TenantID: artifact.Job.TenantID, UserID: artifact.Job.UserID,
		CascadeID: admitted.UserAnonymize.CascadeID, Generation: admitted.UserAnonymize.Generation}
	assertArchivePresent := func() {
		t.Helper()
		content, err := root.ReadFile(artifact.Filename)
		defer clear(content)
		if err != nil || len(content) == 0 || !bytes.Equal(artifact.Ciphertext, content) {
			t.Fatal("the original private archive is missing or changed", err)
		}
	}
	assertArchivePresent()
	forged := scope
	forged.Generation++
	if batch, err := worker.ProcessAnonymizedExportBatch(ctx, forged, 0, 1); err == nil || len(batch.Jobs) != 0 {
		t.Fatal("a different generation reached storage or obtained export status", err)
	}
	assertArchivePresent()

	batch, err := worker.ProcessAnonymizedExportBatch(ctx, scope, 0, 1)
	if err != nil || len(batch.Jobs) != 1 || batch.More {
		t.Fatal("the selected archive did not reach a known and bounded result", err)
	}
	job := batch.Jobs[0]
	if job.ExportID != artifact.Job.ExportID || job.PrivacyEpoch >= admitted.UserAnonymize.PrivacyEpoch || len(job.Objects) != 1 ||
		job.Objects[0].ObjectGeneration != artifact.Generation || job.Objects[0].Result.State != identity.ExportErasureErased || job.Objects[0].Result.OperationID == "" {
		t.Fatal("the worker did not report proven erasure of the original object generation")
	}
	if _, err := root.Lstat(artifact.Filename); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("erased archive still has local ciphertext", err)
	}
	original, stored, err := artifact.Store.ReadScheduledExportErasure(ctx, artifact.Job, artifact.Generation)
	if err != nil || original.Validate() != nil || original.LegalHoldVersion != 1 || stored != job.Objects[0].Result {
		t.Fatal("worker result does not match the retained primary operation", err)
	}
	repeated, err := worker.ProcessAnonymizedExportBatch(ctx, scope, 0, 1)
	if err != nil || !reflect.DeepEqual(repeated, batch) {
		t.Fatal("retry changed the original erasure or fabricated a new result", err)
	}
	var attempts int
	var pending bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM identity.privacy_export_erasure_attempts WHERE export_id=$1),
 EXISTS(SELECT 1 FROM identity.user_anonymize_cascades WHERE tenant_id=$2 AND user_id=$3 AND cascade_id=$4 AND generation=$5::text::numeric AND state='pending')`,
		string(job.ExportID), string(scope.TenantID), string(scope.UserID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10)).Scan(&attempts, &pending); err != nil || attempts != 1 || !pending {
		t.Fatal("archive erasure retried the effect or claimed full anonymization", attempts, pending, err)
	}
}
