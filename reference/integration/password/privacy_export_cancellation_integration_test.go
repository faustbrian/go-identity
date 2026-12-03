//go:build integration

package passwordintegration_test

import (
	"context"
	"encoding/base64"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	database "github.com/faustbrian/go-postgres"
)

// Compose after native download consumption while the original password cookie
// remains live. Cancellation owns durable denial and cleanup scheduling only;
// this fixture performs no object-store erasure.
func proveNativePrivacyExportCancellation(t *testing.T, ctx context.Context, pool *database.Pool, config sessionpg.PrivacyDownloadIssuerConfig, req sessionpg.PrivacyDownloadIssueRequest, statusOwner *sessionpg.PrivacyExportStatusReader, cookieWire, csrfWire string) {
	t.Helper()
	cancelConfig := sessionpg.PrivacyExportCancellerConfig{
		Coordinator: config.Coordinator, Source: config.Source, Authorization: config.Authorization,
		PolicyID: config.PolicyID, PolicyVersion: config.PolicyVersion, AuditRetentionVersion: config.AuditRetentionVersion,
		Origin: config.Origin, CSRF: config.CSRF, EvidenceKeys: config.EvidenceKeys,
	}
	owner, err := sessionpg.NewPrivacyExportCanceller(pool, cancelConfig)
	if err != nil {
		t.Fatal("compose original fresh-cookie cancellation owner", err)
	}
	request := sessionpg.PrivacyExportCancellationRequest{
		Source: req.Source, CSRF: req.CSRF, Origin: req.Origin,
		Intent: identity.PrivacyExportCancelRequest{JobID: req.ExportID, ExpectedVersion: req.PublicationGeneration},
	}
	statusRequest := sessionpg.PrivacyExportStatusRequest{Source: req.Source, Origin: req.Origin, ExportID: req.ExportID}
	originalStatus, err := statusOwner.Status(ctx, statusRequest)
	if err != nil || originalStatus.Validate() != nil || originalStatus.Status != identity.PrivacyExportReady ||
		originalStatus.ObjectState != "published" || originalStatus.Version != req.PublicationGeneration ||
		originalStatus.ErasureStatus != identity.PrivacyExportErasureNotRequired || originalStatus.ErasureOperation != nil {
		t.Fatal("cancellation fixture requires the original ready authenticated publication", err)
	}
	type custody struct {
		job, objects string
	}
	readCustody := func(t *testing.T) custody {
		t.Helper()
		var found custody
		if err := pool.Raw().QueryRow(ctx, `SELECT to_jsonb(j)::text,
 COALESCE((SELECT jsonb_agg(to_jsonb(o) ORDER BY o.worker_generation)::text
 FROM identity.privacy_export_objects o WHERE o.export_id=j.export_id),'[]')
FROM identity.privacy_export_jobs j WHERE tenant_id=$1 AND export_id=$2`,
			string(req.Source.TenantID), string(req.ExportID)).Scan(&found.job, &found.objects); err != nil {
			t.Fatal("read independently committed cancellation custody", err)
		}
		return found
	}
	var subject identity.UserID
	if err := pool.Raw().QueryRow(ctx, `SELECT user_id FROM identity.privacy_export_jobs WHERE tenant_id=$1 AND export_id=$2`,
		string(req.Source.TenantID), string(req.ExportID)).Scan(&subject); err != nil {
		t.Fatal("read original publication subject", err)
	}
	original := readCustody(t)
	t.Run("cancellation rechecks policy after subject admission", func(t *testing.T) {
		policy := cancelConfig
		permitted := true
		policy.Authorization = privacyExportStatusPolicy(func(ctx context.Context, call authorization.DecisionContext) (authorization.Decision, error) {
			if permitted {
				return config.Authorization.Decide(ctx, call)
			}
			return authorization.Decision{Outcome: authorization.Deny, Revision: call.PolicyRevision}, nil
		})
		reader, err := sessionpg.NewPrivacyExportCanceller(pool, policy)
		if err != nil {
			t.Fatal("compose current cancellation policy", err)
		}
		got, err := reader.CancelAdmitted(ctx, request, func(context.Context, identity.TenantID, identity.UserID) error {
			permitted = false
			return nil
		})
		if permitted || err == nil || !reflect.DeepEqual(got, identity.PrivacyExportCancelResult{}) || readCustody(t) != original {
			t.Fatal("cancellation retained a stale policy allow after admission", err)
		}
	})
	t.Run("final policy denial rolls back staged cancellation and cleanup", func(t *testing.T) {
		policy := cancelConfig
		evaluations := 0
		policy.Authorization = privacyExportStatusPolicy(func(ctx context.Context, call authorization.DecisionContext) (authorization.Decision, error) {
			evaluations++
			if call.Request.Action != "identity.privacy-export.cancel" ||
				call.Request.Subject.ID != authorization.SubjectID(subject) ||
				call.Request.Resource.ID != authorization.ResourceID(req.ExportID) {
				t.Fatal("cancellation substituted its configured policy request")
			}
			if evaluations < 3 {
				return config.Authorization.Decide(ctx, call)
			}
			return authorization.Decision{Outcome: authorization.Deny, Revision: call.PolicyRevision}, nil
		})
		reader, err := sessionpg.NewPrivacyExportCanceller(pool, policy)
		if err != nil {
			t.Fatal("compose final cancellation policy", err)
		}
		got, err := reader.Cancel(ctx, request)
		if evaluations != 3 || err == nil || !reflect.DeepEqual(got, identity.PrivacyExportCancelResult{}) || readCustody(t) != original {
			t.Fatal("final policy denial did not roll back cancellation", evaluations, err)
		}
	})
	foreignTenant, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal("foreign cancellation tenant fixture entropy", err)
	}
	foreignExport, err := identity.NewPrivacyExportJobID()
	if err != nil {
		t.Fatal("absent cancellation export fixture entropy", err)
	}
	for _, variant := range []struct {
		name   string
		change func(*sessionpg.PrivacyExportCancellationRequest)
	}{
		{"missing cookie", func(r *sessionpg.PrivacyExportCancellationRequest) { r.Source.Credential = session.Credential{} }},
		{"wrong tenant", func(r *sessionpg.PrivacyExportCancellationRequest) {
			r.Source.TenantID = identity.TenantID(foreignTenant)
		}},
		{"wrong export", func(r *sessionpg.PrivacyExportCancellationRequest) { r.Intent.JobID = foreignExport }},
		{"missing CSRF", func(r *sessionpg.PrivacyExportCancellationRequest) { r.CSRF = session.CSRFToken{} }},
		{"foreign origin", func(r *sessionpg.PrivacyExportCancellationRequest) { r.Origin = "https://another.example.test" }},
		{"stale version", func(r *sessionpg.PrivacyExportCancellationRequest) { r.Intent.ExpectedVersion++ }},
	} {
		t.Run("native cancellation denies "+variant.name+" without metadata", func(t *testing.T) {
			bad := request
			variant.change(&bad)
			got, err := owner.Cancel(ctx, bad)
			if err == nil || !reflect.DeepEqual(got, identity.PrivacyExportCancelResult{}) {
				t.Fatal("denied native cancellation disclosed a job outcome or erasure operation", err)
			}
			if readCustody(t) != original {
				t.Fatal("denied native cancellation changed publication or erasure custody")
			}
		})
	}

	result := commitSelectedPrivacyExportHTTPCancel(t, ctx, pool, owner, statusOwner, request, cookieWire, csrfWire)
	if result.Validate() != nil || result.Status != identity.PrivacyExportCancelled ||
		result.ErasureStatus != identity.PrivacyExportErasurePending || result.ErasureOperation == nil ||
		!result.ErasureOperation.ReconciliationRequired {
		t.Fatal("browser cancellation did not acknowledge durable denial separately from pending cleanup")
	}
	var jobState, objectState, operation, erasureGeneration, reason string
	var requestedAt, deadline time.Time
	if err := pool.Raw().QueryRow(ctx, `SELECT j.status,o.status,o.erasure_operation_id,o.erasure_generation::text,
o.erasure_reason,o.erasure_requested_at,o.erasure_deadline
FROM identity.privacy_export_jobs j JOIN identity.privacy_export_objects o
ON o.tenant_id=j.tenant_id AND o.user_id=j.user_id AND o.export_id=j.export_id AND o.worker_generation=j.worker_generation
WHERE j.tenant_id=$1 AND j.user_id=$2 AND j.export_id=$3 AND j.worker_generation=$4::numeric`,
		string(req.Source.TenantID), string(subject), string(req.ExportID), strconv.FormatUint(req.PublicationGeneration, 10)).Scan(
		&jobState, &objectState, &operation, &erasureGeneration, &reason, &requestedAt, &deadline); err != nil ||
		jobState != "cancelled" || objectState != "erasure-pending" || operation != string(result.ErasureOperation.OperationID) ||
		erasureGeneration != strconv.FormatUint(result.ErasureOperation.Generation, 10) || reason != "job-terminated" || !deadline.After(requestedAt) {
		t.Fatal("native cancellation result was not backed by the exact committed job and pending operation", err)
	}

	assertProtectedAudit := func(t *testing.T) {
		t.Helper()
		op := kernel.PrivacyExportCancellationRegistration().Operation
		rows, err := pool.Raw().Query(ctx, `SELECT b.command_id,r.canonical_record
FROM audit.identity_command_bindings b JOIN audit.records r ON r.record_id=b.event_id
JOIN identity.commands c ON c.tenant_id=b.tenant_id AND c.command_id=b.command_id
WHERE b.tenant_id=$1 AND c.purpose=$2 AND c.state='committed' AND r.action=$3 AND r.outcome=$4`,
			string(req.Source.TenantID), op.OperationID, kernel.PrivacyExportCancellationAudit, int64(audit.OutcomeSucceeded))
		if err != nil {
			t.Fatal("read committed protected cancellation audit", err)
		}
		defer rows.Close()
		found := false
		for rows.Next() {
			var command, canonical []byte
			if err := rows.Scan(&command, &canonical); err != nil {
				t.Fatal("read exact cancellation audit binding", err)
			}
			record, err := audit.ParseCanonicalJSON(canonical, audit.DefaultLimits())
			if err != nil {
				t.Fatal("parse retained canonical cancellation audit", err)
			}
			if record.Subject().ID() != string(req.ExportID) {
				continue
			}
			if record.Action() != kernel.PrivacyExportCancellationAudit || record.Subject().Type() != "privacy_export" ||
				record.Actor().ID() != string(subject) || record.Attributes()["retention.class"] != "protected" ||
				record.Attributes()["command.id"] != base64.RawURLEncoding.EncodeToString(command) {
				t.Fatal("cancellation audit lost its exact subject, owner, protected retention or committed command")
			}
			found = true
		}
		if err := rows.Err(); err != nil || !found {
			t.Fatal("successful cancellation has no canonical protected audit on a committed native command", err)
		}
	}
	assertProtectedAudit(t)
	committed := readCustody(t)
	for range 3 {
		repeated, err := owner.Cancel(ctx, request)
		if err != nil || !reflect.DeepEqual(repeated, result) || readCustody(t) != committed {
			t.Fatal("keyless native repeat replaced the operation or renewed original erasure custody", err)
		}
	}
	// Each call may have its own protected audit, but it must continue to refer
	// to the same durable cleanup rather than creating another erasure request.
	assertProtectedAudit(t)
	wantStatus := originalStatus
	wantStatus.Status, wantStatus.ObjectState = identity.PrivacyExportCancelled, "erasure-pending"
	wantStatus.ErasureStatus, wantStatus.ErasureOperation = result.ErasureStatus, result.ErasureOperation
	status, err := statusOwner.Status(ctx, statusRequest)
	if err != nil || status.Validate() != nil || !reflect.DeepEqual(status, wantStatus) {
		t.Fatal("native status disagreed with cancellation or changed original contributor and expiry metadata", err)
	}
	archive, generation, err := kernel.ObserveCurrentPrivacyDownloadArchive(ctx, pool, config.EvidenceKeys,
		kernel.PrivacyExportWorkerJobKey{TenantID: req.Source.TenantID, UserID: subject, ExportID: req.ExportID})
	_, _, storageBinding := archive.StorageBinding()
	_, plaintextBinding := archive.PlaintextBinding()
	if err == nil || generation != 0 || archive.Manifest().Valid() || storageBinding || plaintextBinding {
		t.Fatal("cancelled publication still released current archive or download staging custody", err)
	}
}
