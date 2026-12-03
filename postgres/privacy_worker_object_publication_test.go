package postgres

import (
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestPrivacyWorkerPublicationDecisions(t *testing.T) {
	now := time.Date(2026, 11, 12, 0, 0, 0, 0, time.UTC)
	for _, tt := range []struct {
		name   string
		change func(*privacyPublicationIdentity, *privacyWorkerJob, *privacyPublicationObject, *PrivacyExportWorkerLeaseRecord)
		reason string
		status identity.PrivacyExportStatus
		denied bool
	}{
		{"current running", func(*privacyPublicationIdentity, *privacyWorkerJob, *privacyPublicationObject, *PrivacyExportWorkerLeaseRecord) {
		}, "", identity.PrivacyExportReady, false},
		{"exclusive worker expiry", func(_ *privacyPublicationIdentity, _ *privacyWorkerJob, _ *privacyPublicationObject, lease *PrivacyExportWorkerLeaseRecord) {
			lease.LeaseUntil = now
		}, "lifetime-expired", identity.PrivacyExportExpired, false},
		{"exclusive artifact expiry", func(_ *privacyPublicationIdentity, job *privacyWorkerJob, object *privacyPublicationObject, _ *PrivacyExportWorkerLeaseRecord) {
			job.status, object.result.State, object.manifest.ExpiresAtMicroseconds = identity.PrivacyExportReady, "published", now.UnixMicro()
		}, "lifetime-expired", identity.PrivacyExportExpired, false},
		{"historical ready ignores expired worker lease only", func(_ *privacyPublicationIdentity, job *privacyWorkerJob, object *privacyPublicationObject, lease *PrivacyExportWorkerLeaseRecord) {
			job.status, object.result.State, lease.LeaseUntil = identity.PrivacyExportReady, "published", now.Add(-time.Second)
		}, "", identity.PrivacyExportReady, false},
		{"newer generation retains its job state", func(_ *privacyPublicationIdentity, job *privacyWorkerJob, _ *privacyPublicationObject, _ *PrivacyExportWorkerLeaseRecord) {
			job.record.Generation++
		}, "losing-generation", identity.PrivacyExportRunning, false},
		{"hold never makes object ready", func(owner *privacyPublicationIdentity, _ *privacyWorkerJob, _ *privacyPublicationObject, _ *PrivacyExportWorkerLeaseRecord) {
			owner.hold = true
		}, "legal-hold", identity.PrivacyExportCancelled, false},
		{"inconsistent ready pair does not qualify as stale", func(_ *privacyPublicationIdentity, job *privacyWorkerJob, _ *privacyPublicationObject, _ *PrivacyExportWorkerLeaseRecord) {
			job.status = identity.PrivacyExportReady
		}, "", identity.PrivacyExportReady, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			owner := privacyPublicationIdentity{status: "active", disposition: "idle", version: "2", authority: "3", epoch: "4"}
			input := PrivacyExportWorkerLeaseRecord{Generation: 1, LeaseUntil: now.Add(time.Second), Deadline: now.Add(time.Minute)}
			job := privacyWorkerJob{status: identity.PrivacyExportRunning, record: input, admission: identity.PrivacyExportRequestReceipt{
				Snapshot: identity.PrivacyExportSnapshotRecordV1{IdentityVersion: 2, PrivacyEpoch: 4}, ExpectedAuthorityVersion: 3,
			}}
			object := privacyPublicationObject{manifest: identity.PrivacyExportSealedManifestRecordV1{ExpiresAtMicroseconds: now.Add(time.Hour).UnixMicro()},
				result: PrivacyExportWorkerPublicationRecord{State: "sealed"}}
			tt.change(&owner, &job, &object, &input)
			reason, status, err := decidePrivacyPublication(owner, job, object, input, now)
			if reason != tt.reason || status != tt.status || (err != nil) != tt.denied {
				t.Fatalf("publication decision got %q %q %v; want %q %q denied=%t", reason, status, err, tt.reason, tt.status, tt.denied)
			}
		})
	}
}
