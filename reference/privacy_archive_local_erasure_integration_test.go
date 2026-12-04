//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"net/http"
	"os"
	"reflect"
	"runtime"
	"strconv"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
)

func TestReferencePostgresAuthenticatedReleasedArchiveErasure(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("local archive erasure requires the supported filesystem fence")
	}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true,
		privacyArchiveHolds: true, privacyArchiveErasure: true,
	}, true)
}

func proveReferenceLocalArchiveErasure(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, c reference.StoreConfiguration, policy *referencePrivacyArchiveHoldAdministrationPolicy, client *http.Client, base, origin string, messages <-chan string) {
	t.Helper()
	holds, err := features.PrivacyArchiveHoldAdministration()
	if err != nil || holds == nil {
		t.Fatal("selected authenticated archive hold owner unavailable", err)
	}
	erasure, err := features.PrivacyArchiveErasure()
	if err != nil || erasure == nil || c.PrivacyArchiveHoldAdministration == nil || !c.PrivacyArchiveHoldAdministration.EnableErasure {
		t.Fatal("explicitly selected local archive erasure owner unavailable", err)
	}
	var consumer identity.ExportErasureConsumer = erasure
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	transport := *client
	transport.Jar = nil
	actorCookies, actorCSRF := referenceImpersonationAdmin(t, ctx, &transport, base, origin, features, workers, messages, "archive-erasure-administrator")
	actor := organizationHumanFromSession(t, ctx, sessions, actorCookies, actorCSRF)
	target := registerReferenceOrganizationHuman(t, ctx, &transport, base, origin, features, workers, messages, "archive-erasure-target")
	if actor.user == target.user {
		t.Fatal("local archive erasure requires distinct genuine administrator and password subject")
	}
	policy.actor, policy.target = actor.user, target.user
	csrf, err := session.ParseCSRFToken(actorCSRF)
	if err != nil {
		t.Fatal("original administrator synchronizer unavailable", err)
	}
	artifact := prepareReferenceLocalErasureArchive(t, ctx, f, features, c, target)
	if artifact.Job.TenantID != otpTenant || artifact.Job.UserID != target.user || artifact.Generation == 0 || artifact.ObjectID == "" || len(artifact.Ciphertext) == 0 || artifact.Store == nil {
		t.Fatal("real published archive fixture lost its exact subject or ciphertext custody")
	}
	root := c.PrivacyArchiveHoldAdministration.ArchiveRoot
	assertPrivateBytes := func(name string, expected []byte) {
		t.Helper()
		file, err := root.Open(name)
		if err != nil {
			t.Fatal("private archive object unavailable", err)
		}
		info, statErr := file.Stat()
		body, readErr := io.ReadAll(io.LimitReader(file, int64(len(expected))+1))
		closeErr := file.Close()
		defer clear(body)
		if statErr != nil || readErr != nil || closeErr != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || !bytes.Equal(body, expected) {
			t.Fatal("private archive object lost its exact bytes or restricted custody")
		}
	}
	assertPrivateBytes(artifact.Filename, artifact.Ciphertext)
	ready, err := artifact.Store.ReadPrivacyExportStatus(ctx, artifact.Job)
	if err != nil || ready.Validate() != nil || ready.Status != identity.PrivacyExportReady || ready.ObjectState != "published" || ready.Version != artifact.Generation {
		t.Fatal("erasure witness did not start with a genuinely sealed and published archive", err)
	}
	sentinelID, err := identity.NewCommandID()
	if err != nil || string(sentinelID) == string(artifact.ObjectID) {
		t.Fatal("independent private object identity unavailable", err)
	}
	sentinelName := "object-" + string(sentinelID)
	sentinelBytes := []byte("independent-private-object-must-survive")
	sentinel, err := root.OpenFile(sentinelName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal("create unrelated private sentinel", err)
	}
	n, writeErr := sentinel.Write(sentinelBytes)
	syncErr := sentinel.Sync()
	closeErr := sentinel.Close()
	if writeErr != nil || syncErr != nil || closeErr != nil || n != len(sentinelBytes) {
		t.Fatal("persist unrelated private sentinel")
	}
	type subjectState struct {
		held           bool
		version, epoch uint64
	}
	readSubject := func() subjectState {
		t.Helper()
		var found subjectState
		if err := f.pool.Raw().QueryRow(ctx, `SELECT legal_hold,legal_hold_version,privacy_epoch
FROM identity.users WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(target.user)).Scan(&found.held, &found.version, &found.epoch); err != nil {
			t.Fatal("read exact archive subject hold and privacy epoch", err)
		}
		return found
	}
	readPrimary := func() [2]string {
		t.Helper()
		var found [2]string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT to_jsonb(o)::text,
 (SELECT coalesce(jsonb_agg(to_jsonb(a) ORDER BY a.operation_id)::text,'[]')
  FROM identity.privacy_export_erasure_attempts a WHERE a.export_id=o.export_id AND a.object_generation=o.worker_generation)
FROM identity.privacy_export_objects o WHERE o.export_id=$1 AND o.worker_generation=$2::numeric
 AND o.tenant_id=$3 AND o.user_id=$4 AND o.object_id=$5`, string(artifact.Job.ExportID), strconv.FormatUint(artifact.Generation, 10),
			string(artifact.Job.TenantID), string(artifact.Job.UserID), string(artifact.ObjectID)).Scan(&found[0], &found[1]); err != nil {
			t.Fatal("read exact retained object and durable erasure attempts", err)
		}
		return found
	}
	type privateEntry struct {
		mode    os.FileMode
		size    int64
		changed time.Time
		digest  [32]byte
	}
	readFiles := func() map[string]privateEntry {
		t.Helper()
		directory, err := root.Open(".")
		if err != nil {
			t.Fatal("open private archive inventory", err)
		}
		entries, readErr := directory.ReadDir(-1)
		closeErr := directory.Close()
		if readErr != nil || closeErr != nil {
			t.Fatal("read private archive inventory")
		}
		found := make(map[string]privateEntry, len(entries))
		for _, entry := range entries {
			file, err := root.Open(entry.Name())
			if err != nil {
				t.Fatal("open private archive inventory entry", err)
			}
			info, statErr := file.Stat()
			digest := sha256.New()
			_, hashErr := io.Copy(digest, file)
			closeErr := file.Close()
			if statErr != nil || hashErr != nil || closeErr != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
				t.Fatal("private archive inventory lost restricted regular-file custody")
			}
			var sum [32]byte
			copy(sum[:], digest.Sum(nil))
			found[entry.Name()] = privateEntry{mode: info.Mode(), size: info.Size(), changed: info.ModTime(), digest: sum}
		}
		return found
	}
	key := func(value string) identity.IdempotencyKey {
		t.Helper()
		found, err := identity.NewIdempotencyKey([]byte(value))
		if err != nil {
			t.Fatal(err)
		}
		return found
	}
	initial := readSubject()
	if initial.held || initial.version == 0 || initial.epoch == 0 {
		t.Fatal("published target did not begin with a current unheld privacy epoch")
	}
	place := reference.AdminPrivacyArchiveHoldRequest{
		TenantID: otpTenant, UserID: target.user, Bearer: auth.NewBearerCredential(actorCookies[0].Value),
		CSRF: csrf, Key: key("reference-local-archive-erasure-place"), ExpectedVersion: initial.version, Reason: "security",
	}
	placed, err := holds.Place(ctx, place)
	if err != nil || placed.Outcome != identity.CommitOutcomeCommitted || placed.Feature == nil || placed.Feature.BeforeVersion != initial.version || placed.Feature.AfterVersion != initial.version+1 {
		t.Fatal("genuine administrator did not commit the exact original hold placement", err)
	}
	heldVersion := placed.Feature.AfterVersion
	if readSubject() != (subjectState{held: true, version: heldVersion, epoch: initial.epoch + 1}) {
		t.Fatal("hold did not invalidate the original published privacy epoch")
	}
	held, retained, err := artifact.Store.ReadScheduledExportErasure(ctx, artifact.Job, artifact.Generation)
	if err != nil || held.Validate() != nil || held.Custody != identity.ExportErasureSealedArchive || held.ExportID != artifact.Job.ExportID || held.SubjectID != target.user || held.ObjectGeneration != artifact.Generation || held.LegalHoldVersion != heldVersion || held.PrivacyEpoch != initial.epoch || held.Reason != identity.ExportErasureLegalHold || held.ManifestDigest == ([32]byte{}) || retained != (identity.ExportErasureResult{OperationID: held.OperationID, Generation: held.Generation, State: identity.ExportErasureRetainedUnderHold}) {
		t.Fatal("authenticated placement did not schedule exact retained sealed-archive erasure", err)
	}
	heldPrimary, heldFiles := readPrimary(), readFiles()
	if heldPrimary[1] != "[]" {
		t.Fatal("hold placement fabricated a physical erasure attempt")
	}
	if result, err := consumer.ApplyExportErasure(ctx, held); err != nil || result != retained {
		t.Fatal("held archive apply did not retain the exact primary result", err)
	}
	if request, result, err := erasure.ResumeHeldErasure(ctx, artifact.Job, artifact.Generation, heldVersion); err == nil || request != (identity.ExportErasureRequest{}) || result != (identity.ExportErasureResult{}) {
		t.Fatal("still-held archive admitted an erasure successor", err)
	}
	if readPrimary() != heldPrimary || !reflect.DeepEqual(readFiles(), heldFiles) {
		t.Fatal("held apply or resume changed ciphertext, filesystem fences, or durable attempts")
	}
	assertPrivateBytes(artifact.Filename, artifact.Ciphertext)
	assertPrivateBytes(sentinelName, sentinelBytes)
	release := place
	release.Key, release.ExpectedVersion, release.Reason = key("reference-local-archive-erasure-release"), heldVersion, "reviewed"
	released, err := holds.Release(ctx, release)
	if err != nil || released.Outcome != identity.CommitOutcomeCommitted || released.Feature == nil || released.Feature.BeforeVersion != heldVersion || released.Feature.AfterVersion != heldVersion+1 {
		t.Fatal("genuine administrator did not acknowledge the exact committed hold release", err)
	}
	releasedVersion := released.Feature.AfterVersion
	if readSubject() != (subjectState{version: releasedVersion, epoch: initial.epoch + 1}) || readPrimary() != heldPrimary {
		t.Fatal("release restored the old privacy epoch or manufactured erasure evidence")
	}
	resumed, pending, err := erasure.ResumeHeldErasure(ctx, artifact.Job, artifact.Generation, releasedVersion)
	if err != nil || resumed.Validate() != nil || resumed.OperationID == held.OperationID || resumed.Generation != held.Generation+1 || resumed.LegalHoldVersion != releasedVersion || pending != (identity.ExportErasureResult{OperationID: resumed.OperationID, Generation: resumed.Generation, State: identity.ExportErasurePending}) {
		t.Fatal("acknowledged release did not schedule one exact pending successor", err)
	}
	originalCustody := resumed
	originalCustody.OperationID, originalCustody.Generation, originalCustody.LegalHoldVersion, originalCustody.Deadline = held.OperationID, held.Generation, held.LegalHoldVersion, held.Deadline
	if !reflect.DeepEqual(originalCustody, held) {
		t.Fatal("resumption changed the original sealed archive custody")
	}
	pendingPrimary, pendingFiles := readPrimary(), readFiles()
	if pendingPrimary[1] != "[]" {
		t.Fatal("scheduling a successor fabricated a physical erasure attempt")
	}
	for _, operation := range []struct {
		name string
		run  func(context.Context, identity.ExportErasureRequest) (identity.ExportErasureResult, error)
	}{{"apply", consumer.ApplyExportErasure}, {"status", consumer.ExportErasureStatus}, {"reconcile", consumer.ReconcileExportErasure}} {
		if result, err := operation.run(ctx, held); err == nil || result != (identity.ExportErasureResult{}) || readPrimary() != pendingPrimary || !reflect.DeepEqual(readFiles(), pendingFiles) {
			t.Fatal("superseded held generation reached storage or changed its successor during "+operation.name, err)
		}
	}
	assertPrivateBytes(artifact.Filename, artifact.Ciphertext)
	if result, err := consumer.ApplyExportErasure(ctx, resumed); err != nil || result != (identity.ExportErasureResult{OperationID: resumed.OperationID, Generation: resumed.Generation, State: identity.ExportErasureErased}) {
		t.Fatal("eligible original ciphertext was not durably erased by the selected real consumer", err)
	}
	for _, name := range []string{artifact.Filename, "stage-" + string(artifact.ObjectID)} {
		if _, err := root.Lstat(name); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("erased archive retained its original object or staging bytes", err)
		}
	}
	assertPrivateBytes("archive-write-v1-"+string(artifact.ObjectID), []byte{1})
	assertPrivateBytes(sentinelName, sentinelBytes)
	var attempts, exactAttempts int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*),count(*) FILTER (WHERE operation_id=$1 AND erasure_generation=$4::numeric
 AND legal_hold_version=$5::numeric AND manifest_digest=$6 AND object_ref_digest=$7 AND snapshot_digest=$8
 AND privacy_epoch=$9::numeric AND reservation_claim_id=$10 AND reserved_at=$11
 AND started_at>=reserved_at AND observed_at>=started_at AND evidence='delete-acknowledged')
FROM identity.privacy_export_erasure_attempts WHERE export_id=$2 AND object_generation=$3::numeric`,
		string(resumed.OperationID), string(artifact.Job.ExportID), strconv.FormatUint(artifact.Generation, 10), strconv.FormatUint(resumed.Generation, 10),
		strconv.FormatUint(releasedVersion, 10), resumed.ManifestDigest[:], resumed.ObjectReferenceDigest[:], resumed.SnapshotDigest[:],
		strconv.FormatUint(resumed.PrivacyEpoch, 10), string(resumed.ReservationClaimID), resumed.ReservedAt).Scan(&attempts, &exactAttempts); err != nil || attempts != 1 || exactAttempts != 1 {
		t.Fatal("physical deletion lacks one exact durable acknowledged attempt", err)
	}
	done := identity.ExportErasureResult{OperationID: resumed.OperationID, Generation: resumed.Generation, State: identity.ExportErasureErased}
	terminalPrimary, terminalFiles := readPrimary(), readFiles()
	sameResumption := func(request identity.ExportErasureRequest) bool {
		// PostgreSQL and the immediate scheduling acknowledgement can represent
		// the same instant with different time.Location values.
		if !request.Deadline.Equal(resumed.Deadline) || !request.ReservedAt.Equal(resumed.ReservedAt) {
			return false
		}
		request.Deadline, request.ReservedAt = resumed.Deadline, resumed.ReservedAt
		return request == resumed
	}
	for range 2 {
		for _, operation := range []func(context.Context, identity.ExportErasureRequest) (identity.ExportErasureResult, error){consumer.ApplyExportErasure, consumer.ExportErasureStatus, consumer.ReconcileExportErasure} {
			if result, err := operation(ctx, resumed); err != nil || result != done {
				t.Fatal("terminal retry, status or reconciliation lost exact durable erasure", err)
			}
		}
		if request, result, err := erasure.ResumeHeldErasure(ctx, artifact.Job, artifact.Generation, releasedVersion); err != nil || !sameResumption(request) || result != done {
			t.Fatal("same-release retry replaced the completed erasure operation", err)
		}
		if request, result, err := artifact.Store.ReadScheduledExportErasure(ctx, artifact.Job, artifact.Generation); err != nil || !sameResumption(request) || result != done {
			t.Fatal("primary lost the exact terminal scheduled erasure", err)
		}
		if readPrimary() != terminalPrimary || !reflect.DeepEqual(readFiles(), terminalFiles) {
			t.Fatal("terminal retry or reconciliation changed the durable attempt or filesystem")
		}
	}
	status, err := artifact.Store.ReadPrivacyExportStatus(ctx, artifact.Job)
	if err != nil || status.Validate() != nil || status.Status != identity.PrivacyExportCancelled || status.ErasureStatus != identity.PrivacyExportErasureErased || status.ErasureOperation == nil || status.ErasureOperation.OperationID != resumed.OperationID || status.ErasureOperation.Generation != resumed.Generation || status.ErasureOperation.ReconciliationRequired {
		t.Fatal("terminal primary status confused download denial with physical erasure", err)
	}
}
