//go:build integration

package passwordintegration_test

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	database "github.com/faustbrian/go-postgres"
)

func proveNativePrivacyExportOwnerStatus(t *testing.T, ctx context.Context, pool *database.Pool, config sessionpg.PrivacyDownloadIssuerConfig, req sessionpg.PrivacyDownloadIssueRequest) *sessionpg.PrivacyExportStatusReader {
	t.Helper()
	readerConfig := sessionpg.PrivacyExportStatusReaderConfig{
		Source: config.Source, Authorization: config.Authorization, PolicyVersion: config.PolicyVersion, Origin: config.Origin,
		Worker: kernel.PrivacyExportWorkerStoreConfig{
			MaximumDuration: config.Source.Validation.MaximumDuration, LeaseDuration: 5 * time.Second, JobDuration: time.Minute,
			EvidenceKeys: config.EvidenceKeys,
		},
	}
	owner, err := sessionpg.NewPrivacyExportStatusReader(pool, readerConfig)
	if err != nil {
		t.Fatal("compose authenticated native privacy status owner", err)
	}
	request := sessionpg.PrivacyExportStatusRequest{Source: req.Source, Origin: req.Origin, ExportID: req.ExportID}

	var subject, jobState, objectState string
	var manifestWire []byte
	if err := pool.Raw().QueryRow(ctx, `SELECT j.user_id,j.status,o.status,o.manifest_record
FROM identity.privacy_export_jobs j JOIN identity.privacy_export_objects o
ON o.tenant_id=j.tenant_id AND o.user_id=j.user_id AND o.export_id=j.export_id AND o.worker_generation=j.worker_generation
WHERE j.tenant_id=$1 AND j.export_id=$2 AND j.worker_generation=$3::numeric`,
		string(req.Source.TenantID), string(req.ExportID), req.PublicationGeneration).Scan(&subject, &jobState, &objectState, &manifestWire); err != nil {
		t.Fatal("read original ready publication for status expectations", err)
	}
	var manifest identity.PrivacyExportSealedManifestRecordV1
	if err := json.Unmarshal(manifestWire, &manifest); err != nil || jobState != "ready" || objectState != "published" ||
		manifest.ExportID != req.ExportID || manifest.TenantID != req.Source.TenantID || string(manifest.SubjectID) != subject || len(manifest.Fragments) == 0 {
		t.Fatal("authenticated status fixture requires the original ready publication and contributor manifest", err)
	}
	want := identity.PrivacyExportStatusResult{
		ExportID: req.ExportID, Version: req.PublicationGeneration, Status: identity.PrivacyExportReady, ObjectState: "published",
		Contributors: make([]identity.ContributorReceipt, 0, len(manifest.Fragments)),
		ExpiresAt:    time.UnixMicro(manifest.ExpiresAtMicroseconds).UTC(), ErasureStatus: identity.PrivacyExportErasureNotRequired,
	}
	for _, fragment := range manifest.Fragments {
		contributor := identity.ContributorReceipt{Owner: fragment.ContributorID, Digest: fragment.ContentDigest}
		switch fragment.Classification {
		case identity.PrivacyExportFragmentData:
			contributor.Status = identity.ContributorCompleted
		case identity.PrivacyExportFragmentNotApplicable:
			contributor.Status, contributor.OmissionReason = identity.ContributorOmitted, "not-applicable"
		default:
			t.Fatal("ready fixture retained an unsupported contributor classification")
		}
		want.Contributors = append(want.Contributors, contributor)
	}
	if err := want.Validate(); err != nil {
		t.Fatal("original ready publication has invalid status expectations", err)
	}
	assertReady := func(t *testing.T, got identity.PrivacyExportStatusResult, err error) {
		t.Helper()
		if err != nil || got.Validate() != nil || !reflect.DeepEqual(got, want) {
			t.Fatal("authenticated status changed exact job, generation, object, contributor, expiry or erasure metadata", err)
		}
	}
	assertDenied := func(t *testing.T, got identity.PrivacyExportStatusResult, err error) {
		t.Helper()
		if err == nil || !reflect.DeepEqual(got, identity.PrivacyExportStatusResult{}) {
			t.Fatal("denied authenticated status disclosed primary export metadata", err)
		}
	}
	t.Run("original cookie observes its exact ready publication", func(t *testing.T) {
		got, err := owner.Status(ctx, request)
		assertReady(t, got, err)
	})

	foreignTenant, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal("create foreign status tenant fixture", err)
	}
	foreignExport, err := identity.NewPrivacyExportJobID()
	if err != nil {
		t.Fatal("create absent status job fixture", err)
	}
	for _, variant := range []struct {
		name   string
		change func(*sessionpg.PrivacyExportStatusRequest)
	}{
		{name: "wrong origin", change: func(r *sessionpg.PrivacyExportStatusRequest) { r.Origin = "https://another.example.test" }},
		{name: "missing cookie", change: func(r *sessionpg.PrivacyExportStatusRequest) { r.Source.Credential = session.Credential{} }},
		{name: "wrong tenant", change: func(r *sessionpg.PrivacyExportStatusRequest) { r.Source.TenantID = identity.TenantID(foreignTenant) }},
		{name: "wrong job", change: func(r *sessionpg.PrivacyExportStatusRequest) { r.ExportID = foreignExport }},
	} {
		t.Run("status denies "+variant.name+" without metadata", func(t *testing.T) {
			bad := request
			variant.change(&bad)
			got, err := owner.Status(ctx, bad)
			assertDenied(t, got, err)
		})
	}

	t.Run("subject admission receives only the exact authenticated scope", func(t *testing.T) {
		calls := 0
		got, err := owner.StatusAdmitted(ctx, request, func(admissionCtx context.Context, tenant identity.TenantID, user identity.UserID) error {
			calls++
			if admissionCtx == nil || admissionCtx.Err() != nil || tenant != req.Source.TenantID || user != manifest.SubjectID {
				t.Fatal("status admission received a substituted or unauthenticated subject")
			}
			return nil
		})
		assertReady(t, got, err)
		if calls != 1 {
			t.Fatal("authenticated status did not admit its exact subject once")
		}
	})
	t.Run("refused subject admission releases no metadata", func(t *testing.T) {
		calls := 0
		got, err := owner.StatusAdmitted(ctx, request, func(admissionCtx context.Context, tenant identity.TenantID, user identity.UserID) error {
			calls++
			if admissionCtx == nil || admissionCtx.Err() != nil || tenant != req.Source.TenantID || user != manifest.SubjectID {
				t.Fatal("refused status admission received an unverified subject")
			}
			return errors.New("fixture refuses status admission")
		})
		assertDenied(t, got, err)
		if calls != 1 {
			t.Fatal("status did not request subject admission exactly once")
		}
	})
	t.Run("missing subject admission releases no metadata", func(t *testing.T) {
		got, err := owner.StatusAdmitted(ctx, request, nil)
		assertDenied(t, got, err)
	})
	t.Run("current policy denial discards the original observation", func(t *testing.T) {
		candidate := readerConfig
		evaluations := 0
		candidate.Authorization = privacyExportStatusPolicy(func(_ context.Context, call authorization.DecisionContext) (authorization.Decision, error) {
			evaluations++
			if call.Request.Tenant != authorization.TenantID(req.Source.TenantID) ||
				call.Request.Subject.ID != authorization.SubjectID(manifest.SubjectID) ||
				call.Request.Action != "identity.privacy-export.status" ||
				call.Request.Resource.Type != "privacy_export" || call.Request.Resource.ID != authorization.ResourceID(req.ExportID) {
				t.Fatal("status evaluated a substituted action, actor or resource")
			}
			if evaluations == 1 {
				return authorization.Decision{Outcome: authorization.Allow, Revision: call.PolicyRevision}, nil
			}
			return authorization.Decision{Outcome: authorization.Deny, Revision: call.PolicyRevision}, nil
		})
		reader, err := sessionpg.NewPrivacyExportStatusReader(pool, candidate)
		if err != nil {
			t.Fatal("compose status policy fixture", err)
		}
		got, err := reader.Status(ctx, request)
		assertDenied(t, got, err)
		if evaluations != 2 {
			t.Fatal("status did not recheck current policy after the first allow")
		}
	})
	got, err := owner.Status(ctx, request)
	assertReady(t, got, err)
	return owner
}

type privacyExportStatusPolicy func(context.Context, authorization.DecisionContext) (authorization.Decision, error)

func (check privacyExportStatusPolicy) Decide(ctx context.Context, call authorization.DecisionContext) (authorization.Decision, error) {
	return check(ctx, call)
}
