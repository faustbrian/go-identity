//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	"github.com/faustbrian/go-capability/v2"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	primitive "github.com/faustbrian/go-password/v2"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

type referenceLocalErasureArchive struct {
	Job        kernel.PrivacyExportWorkerJobKey
	Generation uint64
	ObjectID   kernel.PrivacyExportWorkerObjectID
	Filename   string
	Ciphertext []byte
	Store      *kernel.PrivacyExportWorkerStore
	Lease      kernel.PrivacyExportWorkerLease
	Seal       kernel.PrivacyExportWorkerObjectSeal
	Manifest   identity.PrivacyExportSealedManifestRecordV1
}

// Install before genuine signup so native tracking, not a version-derived
// backfill, supplies the identity contributor's retained lifecycle frontier.
func installReferenceLocalErasureArchiveHistory(t *testing.T, ctx context.Context, f liveStores) {
	t.Helper()
	positions := kernel.LifecyclePositionMigrationSource{Base: kernel.MigrationSource{}, Version: 4000}
	history, err := (kernel.PrivacyExportFragmentMigrationSource{Base: positions, Version: 4001}).Load(ctx)
	if err != nil {
		t.Fatal("load native local archive projection histories", err)
	}
	for _, migration := range history {
		var relation string
		switch migration.Name() {
		case "identity_lifecycle_positions":
			relation = "identity.lifecycle_positions"
		case "identity_privacy_export_fragments":
			relation = "identity.privacy_export_fragments"
		default:
			continue
		}
		var installed bool
		if err := f.pool.Raw().QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL`, relation).Scan(&installed); err != nil {
			t.Fatal("inspect exact optional native projection history", err)
		}
		if !installed {
			if _, err := f.pool.Raw().Exec(ctx, migration.UpSQL()); err != nil {
				t.Fatal("install exact native projection history", migration.Name(), err)
			}
		}
	}
}

// Projection contents are deliberately reduced to the real identity owner.
// These explicit test-only absences do not qualify other production exporters;
// session/password/queue/seal/publication/storage owners are never substituted.
type referenceLocalErasureAbsentProjection struct{ owner string }

func (p referenceLocalErasureAbsentProjection) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: p.owner, ContractID: p.owner + "/privacy-cut-v1", Version: 1}
}

func (p referenceLocalErasureAbsentProjection) CapturePrivacyExportCut(_ context.Context, work kernel.PrivacyExportCutWork) (uint64, error) {
	_, _, _, err := work.Scope(p)
	return 1, err
}

func (p referenceLocalErasureAbsentProjection) CapturePrivacyExportFragment(_ context.Context, work kernel.PrivacyExportFragmentWork) (kernel.PrivacyExportFragmentCapture, error) {
	if _, _, _, err := work.Scope(p); err != nil {
		return kernel.PrivacyExportFragmentCapture{}, err
	}
	return kernel.PrivacyExportFragmentCapture{Position: 1, Classification: identity.PrivacyExportFragmentNotApplicable}, nil
}

type referenceLocalErasureArchivePolicy struct{ subject identity.UserID }

func (p referenceLocalErasureArchivePolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	r := c.Request
	allowedAction := r.Action == "identity.password.verify" || r.Action == "identity.privacy-export.request"
	self := p.subject != "" && r.Subject.Kind == authorization.SubjectUser && r.Subject.ID == authorization.SubjectID(p.subject) && r.Resource.Type == "identity.user" && r.Resource.ID == authorization.ResourceID(p.subject)
	if c.PolicyRevision == 9 && r.Tenant == otpTenant && allowedAction && self {
		return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
	}
	return authorization.Decision{Outcome: authorization.Deny, Revision: 9}, nil
}

func prepareReferenceLocalErasureArchive(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, c reference.StoreConfiguration, target organizationTestHuman) referenceLocalErasureArchive {
	t.Helper()
	return prepareReferenceLocalErasureArchiveWithTTL(t, ctx, f, features, c, target, time.Hour)
}

// referenceExportStage selects how far a genuine export request must get.
type referenceExportStage uint8

const (
	// referenceExportStaged admits and stages the export.
	referenceExportStaged referenceExportStage = iota
	// referenceExportRequestRefused issues the password child and returns the
	// export request's refusal.
	referenceExportRequestRefused
	// referenceExportReauthRefused returns the password reauthentication's
	// refusal to issue the export child.
	referenceExportReauthRefused
)

func prepareReferenceStagedPrivacyExport(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, c reference.StoreConfiguration, target organizationTestHuman, artifactTTL time.Duration, passwordText string, evidence []identity.PrivacyExportEvidenceKey, projections []kernel.Contributor, journalOwners ...string) referenceStagedPrivacyExport {
	t.Helper()
	staged, err := stageReferencePrivacyExport(t, ctx, f, features, c, target, artifactTTL, passwordText, evidence, projections, journalOwners, referenceExportStaged)
	if err != nil {
		t.Fatal("original cookie/password child did not admit its own real export", err)
	}
	return staged
}

// requestRefusedReferencePrivacyExport runs the same genuine export request
// and returns its refusal, for rows where a projection must refuse the cut.
func requestRefusedReferencePrivacyExport(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, c reference.StoreConfiguration, target organizationTestHuman, evidence []identity.PrivacyExportEvidenceKey, projections []kernel.Contributor) error {
	t.Helper()
	_, err := stageReferencePrivacyExport(t, ctx, f, features, c, target, time.Hour, "synthetic-registration-password", evidence, projections, nil, referenceExportRequestRefused)
	if err == nil {
		t.Fatal("the export request was admitted")
	}
	return err
}

// requestReauthRefusedReferencePrivacyExport runs the same genuine password
// reauthentication for an export child and returns its refusal.
func requestReauthRefusedReferencePrivacyExport(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, c reference.StoreConfiguration, target organizationTestHuman, passwordText string, evidence []identity.PrivacyExportEvidenceKey, projections []kernel.Contributor) error {
	t.Helper()
	_, err := stageReferencePrivacyExport(t, ctx, f, features, c, target, time.Hour, passwordText, evidence, projections, nil, referenceExportReauthRefused)
	if err == nil {
		t.Fatal("the password reauthentication issued an export child")
	}
	return err
}

func stageReferencePrivacyExport(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, c reference.StoreConfiguration, target organizationTestHuman, artifactTTL time.Duration, passwordText string, evidence []identity.PrivacyExportEvidenceKey, projections []kernel.Contributor, journalOwners []string, stage referenceExportStage) (referenceStagedPrivacyExport, error) {
	t.Helper()
	if len(evidence) == 0 || c.PasswordVerification == nil || c.PasswordSignup == nil || c.DurableAdmission == nil || len(target.cookies) != 1 {
		t.Fatal("staged export requires the original selected PostgreSQL password graph and evidence")
	}
	installReferenceLocalErasureArchiveHistory(t, ctx, f)
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.ParseToken(target.cookies[0].Value)
	if err != nil {
		t.Fatal("original target cookie unavailable", err)
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	observed, err := sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
	if err != nil || !observed.Authenticated || observed.ValidateAt(time.Now()) != nil {
		t.Fatal("original registered password session is not current", err)
	}
	original, err := observed.Session.Bindings()
	if err != nil || original.UserID != target.user || original.SessionID != target.sessionID || original.Authentication.Proof.Method != "password" {
		t.Fatal("archive fixture did not retain the target's genuine password session", err)
	}
	csrf, err := session.ParseCSRFToken(target.csrf)
	if err != nil {
		t.Fatal("original target synchronizer unavailable", err)
	}
	var version, authority, epoch, frontier uint64
	var subject, status string
	var name *string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT u.user_id,u.status,u.version,u.authority_version,u.privacy_epoch,l.position,p.name
FROM identity.users u JOIN identity.lifecycle_positions l USING(tenant_id,user_id)
LEFT JOIN identity.user_profiles p USING(tenant_id,user_id)
WHERE u.tenant_id=$1 AND u.user_id=$2 AND NOT u.legal_hold`, otpTenant, string(target.user)).Scan(&subject, &status, &version, &authority, &epoch, &frontier, &name); err != nil || subject != string(target.user) || status != "active" || frontier == 0 {
		t.Fatal("archive requires a genuinely tracked active identity, not a fabricated frontier", err)
	}
	publicIdentity := struct {
		ID     string `json:"id"`
		Status string `json:"status"`
		Name   string `json:"name,omitempty"`
	}{ID: subject, Status: status}
	if name != nil {
		publicIdentity.Name = *name
	}
	identityRow, err := json.Marshal(publicIdentity)
	if err != nil {
		t.Fatal(err)
	}
	commandID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	const policyID = "reference-local-erasure-archive"
	intent := identity.PrivacyExportRequestCommand{
		Binding: identity.CommandBinding{CommandID: commandID, TenantID: otpTenant, UserID: target.user, ActorID: identity.ActorID(target.user), ActorKind: authorization.SubjectUser,
			OperationID: "identity.privacy-export.request", PolicyID: policyID, PolicyVersion: 9, SchemaID: "identity-privacy-export", SchemaVersion: 1, CorrelationID: string(commandID)},
		ExpectedIdentityVersion: version, ExpectedAuthorityVersion: authority, ExpectedPrivacyEpoch: epoch,
		SessionID: original.SessionID, SessionVersion: original.Version, MaximumBytes: 1 << 20, ArtifactTTL: artifactTTL,
	}
	for _, owner := range identity.PrivacyExportContributorsV1() {
		projection := identity.PrivacyExportStagedSubjectV1
		for _, journal := range journalOwners {
			if journal != "identity/i18n" {
				t.Fatal("archive fixture only selects the native locale journal")
			}
			if journal == owner {
				projection = identity.PrivacyExportSubjectJournalV1
			}
		}
		intent.Projections = append(intent.Projections, identity.PrivacyExportProjectionSpecV1{ContributorID: owner, ProjectionID: projection})
	}
	policy := referenceLocalErasureArchivePolicy{subject: target.user}
	query := kernel.CommandQueryPolicy{Clock: clock.System{}, Authorization: policy, PolicyVersion: 9}
	coordinatorConfig := c.PasswordVerification.Native.Coordinator
	coordinatorConfig.QueryPolicy, coordinatorConfig.AdmissionPolicy = &query, &query
	coordinatorConfig.TrackLifecyclePositions = true
	// Export admission captures each projection's cut and queues the export
	// in one Work. Its fixture deadlines are load-proof (as in oauth/postgres
	// 3d79f01b): on a loaded runner the inherited 3s budget expired inside
	// the export request and surfaced as an unknown commit. No test here
	// exercises these bounds.
	coordinatorConfig.MaximumDuration, coordinatorConfig.LeaseDuration = 15*time.Second, time.Minute
	issuerConfig := c.PasswordSignup.Issuer
	issuerConfig.Audience = "reference-local-erasure"
	issuer, err := capabilitypg.NewIssuer(issuerConfig)
	if err != nil {
		t.Fatal("compose original password child issuer", err)
	}
	reauthConfig := c.PasswordVerification.Native
	reauthConfig.Coordinator = coordinatorConfig
	reauthConfig.Verifier.Now = c.Session.Native.Execution.Clock.Now
	reauthConfig.Risk.Evaluation = referenceLocalErasureRisk(t, f, c)
	reauthConfig.Issuer = issuerConfig.Crypto.Issuer
	reauthConfig.PrivacyExport = &passwordpg.PrivacyExportProofIssuanceConfig{Issuer: issuer, Audience: issuerConfig.Audience}
	targetProof := passwordpg.ReauthenticationTarget{Purpose: "identity.privacy-export.request", Action: "identity.privacy-export.request", Audience: issuerConfig.Audience}
	reauthConfig.Targets = append(append([]passwordpg.ReauthenticationTarget(nil), reauthConfig.Targets...), targetProof)
	reauth, err := passwordpg.NewReauthenticationService(f.pool, reauthConfig)
	if err != nil {
		t.Fatal("compose native target password ceremony", err)
	}
	cookie, err := passwordpg.NewCookieVerificationWorkflow(reauth, []session.CSRFKey{c.PasswordSignin.Native.CSRFKey})
	if err != nil {
		t.Fatal(err)
	}
	domain, err := kernel.NewRepository(f.pool, kernel.Config{MaximumDuration: reauthConfig.Repository.MaximumDuration})
	if err != nil {
		t.Fatal(err)
	}
	audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		t.Fatal(err)
	}
	admission, err := sessionpg.NewRepositoryWithPrivacyExportAdmission(f.pool, reauthConfig.Session, sessionpg.PrivacyExportAdmissionConfig(reauthConfig.Profile))
	if err != nil {
		t.Fatal(err)
	}
	contributors := []kernel.Contributor{domain, audits, issuer, capabilitypg.NewParticipant(), admission}
	contributors = append(contributors, projections...)
	registry, err := kernel.NewContributorRegistry(contributors)
	if err != nil {
		t.Fatal(err)
	}
	coordinator, err := kernel.NewCoordinator(f.pool, registry, coordinatorConfig)
	if err != nil {
		t.Fatal(err)
	}
	const fragmentsReference = "reference-local-erasure-fragments"
	fragmentKeys := map[string][]byte{fragmentsReference: bytes.Repeat([]byte{0xe8}, 32)}
	queueOwner, err := kernel.NewPrivacyExportUnitOfWork(coordinator, kernel.PrivacyExportUnitOfWorkConfig{
		EvidenceKey: evidence[0], RetainedEvidenceKeys: evidence[1:], RetentionPolicyVersion: 1,
		WrappingKeyReference: fragmentsReference, WrappingKeys: fragmentKeys})
	if err != nil {
		t.Fatal("compose real staged export owner", err)
	}
	capabilities, err := capability.NewService(issuerConfig.Crypto)
	if err != nil {
		t.Fatal(err)
	}
	redact := func(ctx context.Context, in identity.RedactionPolicyInput) (identity.RedactionPolicyDecision, error) {
		return identity.RedactionPolicyDecision{VisibleFields: in.Fields, PolicyID: policyID, PolicyVersion: 9, Reason: "owner"}, ctx.Err()
	}
	queue, err := identity.NewPrivacyExportService(queueOwner, capabilities, policy, redact, identity.PrivacyExportConfig{
		Query: identity.UserQueryConfig{Clock: clock.System{}, MaximumDuration: 20 * time.Second, PolicyID: policyID, PolicyVersion: 9,
			RedactionReasons: []identity.PolicyReason{"owner"}, ValidateCanonicalUserID: func(ctx context.Context, user identity.UserID) error {
				if err := ctx.Err(); err != nil {
					return err
				}
				_, err := identity.ParseSubjectID(string(user))
				return err
			}}, ProofIssuer: issuerConfig.Crypto.Issuer, ProofAudience: issuerConfig.Audience, MaximumProofAge: 5 * time.Minute, EvidenceKeys: evidence})
	if err != nil {
		t.Fatal(err)
	}
	secret, err := primitive.NewSecret([]byte(passwordText))
	if err != nil {
		t.Fatal(err)
	}
	defer secret.Destroy()
	caller := authorization.DecisionContext{PolicyRevision: 9, CorrelationID: string(commandID), Request: authorization.Request{Tenant: otpTenant,
		Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(target.user)}, Action: "identity.password.verify",
		Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(target.user)}}}
	issued, err := cookie.VerifyPrivacyExport(ctx, password.CookieVerificationRequest{CSRFToken: csrf, Request: password.VerificationRequest{
		TenantID: otpTenant, Session: auth.NewBearerCredential(target.cookies[0].Value), Password: secret,
		Target: password.VerificationTarget{Purpose: targetProof.Purpose, Action: targetProof.Action, Audience: targetProof.Audience}, Caller: caller,
		Network: "127.0.0.1", Device: "reference-local-erasure"}}, intent)
	if stage == referenceExportReauthRefused {
		if err == nil && issued.Outcome == identity.CommitOutcomeCommitted {
			return referenceStagedPrivacyExport{}, nil
		}
		return referenceStagedPrivacyExport{}, err
	}
	if err != nil || issued.Outcome != identity.CommitOutcomeCommitted || issued.CommandID == "" || issued.CommandID == commandID {
		t.Fatal("genuine target password and synchronizer did not issue the original export child", err)
	}
	grant, origin, _, err := issuer.ValidateIssuedProof(ctx, f.pool, issued.Proof, "identity.privacy-export.request")
	if err != nil || origin != issued.CommandID {
		t.Fatal("export child has no exact durable password origin", err)
	}
	signed := intent
	signed.Proof = grant
	if _, err := identity.NewPrivacyExportRequestCommand(signed); err != nil {
		t.Fatal("password child did not retain the exact privacy intent", err)
	}
	caller.Request.Action = "identity.privacy-export.request"
	queued, err := queue.Request(ctx, identity.PrivacyExportRequest{Intent: intent, Proof: issued.Proof, ActorScope: caller})
	if stage == referenceExportRequestRefused {
		if err == nil {
			return referenceStagedPrivacyExport{}, nil
		}
		return referenceStagedPrivacyExport{}, err
	}
	if err != nil || queued.CommitOutcome != identity.CommitOutcomeCommitted || queued.Status != identity.PrivacyExportQueued || queued.CommandID != commandID || queued.ExportID == "" {
		return referenceStagedPrivacyExport{}, fmt.Errorf("export not admitted: %w", errors.Join(err, errors.New(string(queued.Status))))
	}
	retained, err := queueOwner.RecoverPrivacyExport(ctx, intent)
	if err != nil || retained.Validate() != nil || retained.Outcome != identity.CommitOutcomeCommitted || retained.Binding != intent.Binding || retained.PrivacyExport == nil || retained.PrivacyExport.Snapshot.ExportID != queued.ExportID {
		t.Fatal("original native queue receipt unavailable", err)
	}
	store, err := kernel.NewPrivacyExportWorkerStore(f.pool, kernel.PrivacyExportWorkerStoreConfig{MaximumDuration: 3 * time.Second,
		LeaseDuration: 30 * time.Second, JobDuration: time.Minute, EvidenceKeys: evidence})
	if err != nil {
		t.Fatal(err)
	}
	reader, err := kernel.NewPrivacyExportWorkerFragmentReader(store, kernel.PrivacyExportWorkerFragmentReaderConfig{WrappingKeyReference: fragmentsReference, WrappingKeys: fragmentKeys})
	if err != nil {
		t.Fatal(err)
	}
	job := kernel.PrivacyExportWorkerJobKey{TenantID: otpTenant, UserID: target.user, ExportID: queued.ExportID}
	claim, err := kernel.NewPrivacyExportWorkerClaimID()
	if err != nil {
		t.Fatal(err)
	}
	lease, err := store.Claim(ctx, job, claim)
	leased, valid := lease.Record()
	if err != nil || !valid || leased.Job != job || leased.Generation != 1 || leased.Snapshot.Record().CommandID != commandID || leased.Snapshot.Record().PrivacyEpoch != epoch+1 {
		t.Fatal("native worker did not claim the original password-origin queue", err)
	}
	return referenceStagedPrivacyExport{Intent: intent, Retained: retained, Store: store, Reader: reader, Lease: lease, IdentityRow: identityRow, Registry: registry}, nil
}

type referenceStagedPrivacyExport struct {
	Intent      identity.PrivacyExportRequestCommand
	Retained    identity.CommandResult
	Store       *kernel.PrivacyExportWorkerStore
	Reader      *kernel.PrivacyExportWorkerFragmentReader
	Lease       kernel.PrivacyExportWorkerLease
	IdentityRow []byte
	Registry    *kernel.ContributorRegistry
}

func prepareReferenceLocalErasureArchiveWithTTL(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, c reference.StoreConfiguration, target organizationTestHuman, artifactTTL time.Duration) referenceLocalErasureArchive {
	t.Helper()
	if c.PrivacyArchiveHoldAdministration == nil || len(c.PrivacyArchiveHoldAdministration.EvidenceKeys) == 0 {
		t.Fatal("local archive requires the original selected PostgreSQL password and hold graph")
	}
	projections := []kernel.Contributor{kernel.NewIdentityPrivacyExportContributor()}
	for _, owner := range identity.PrivacyExportContributorsV1() {
		if owner != "identity" {
			projections = append(projections, referenceLocalErasureAbsentProjection{owner: owner})
		}
	}
	evidence := c.PrivacyArchiveHoldAdministration.EvidenceKeys
	stagedExport := prepareReferenceStagedPrivacyExport(t, ctx, f, features, c, target, artifactTTL, "synthetic-registration-password", evidence, projections)
	intent, retained := stagedExport.Intent, stagedExport.Retained
	store, reader, lease := stagedExport.Store, stagedExport.Reader, stagedExport.Lease
	leased, valid := lease.Record()
	if !valid {
		t.Fatal("staged fixture lost its original worker lease")
	}
	job, identityRow := leased.Job, stagedExport.IdentityRow
	object, err := kernel.NewPrivacyExportWorkerObjectID()
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	staging, err := os.OpenRoot(directory)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := staging.Close(); err != nil {
			t.Error(err)
		}
	})
	const archiveReference = "reference-local-erasure-archive-v1"
	provider, err := keyring.New(map[string][]byte{archiveReference: bytes.Repeat([]byte{0xe9}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	crypto, err := envelope.NewService(provider)
	if err != nil {
		t.Fatal(err)
	}
	sealerConfig := reference.LocalPrivacyExportSealerConfig{Store: store, FragmentReader: reader, Registry: stagedExport.Registry, StagingRoot: staging,
		ArchiveRoot: c.PrivacyArchiveHoldAdministration.ArchiveRoot, Envelope: crypto, KeyReferences: map[uint32]string{1: archiveReference}}
	sealer, err := reference.NewLocalPrivacyExportSealer(sealerConfig)
	if err != nil {
		t.Fatal(err)
	}
	seal, err := sealer.Seal(ctx, lease, object, 1)
	sealed, valid := seal.Record()
	if err != nil || !valid || sealed.Reservation.Job != job || sealed.Reservation.ObjectID != object || sealed.Reservation.Generation != leased.Generation || sealed.Reservation.ObjectReferenceDigest != sha256.Sum256([]byte(object)) {
		t.Fatal("real local sealer did not retain its exact native reservation", err)
	}
	root := c.PrivacyArchiveHoldAdministration.ArchiveRoot
	filename := "object-" + string(object)
	ciphertext, err := root.ReadFile(filename)
	if err != nil || !bytes.HasPrefix(ciphertext, []byte("age-encryption.org/v1\n")) || sealed.Ciphertext.ByteLength != uint64(len(ciphertext)) || sealed.Ciphertext.Digest != sha256.Sum256(ciphertext) {
		t.Fatal("native seal does not describe the actual encrypted archive", err)
	}
	info, err := root.Stat(filename)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		t.Fatal("real archive is not a private regular file", err)
	}
	var manifestWire, manifestDigest []byte
	if err := f.pool.Raw().QueryRow(ctx, `SELECT manifest_record,manifest_digest FROM identity.privacy_export_objects
WHERE tenant_id=$1 AND user_id=$2 AND export_id=$3 AND object_id=$4 AND status='sealed'`, otpTenant, string(target.user), string(job.ExportID), string(object)).Scan(&manifestWire, &manifestDigest); err != nil {
		t.Fatal("exact native sealed manifest unavailable", err)
	}
	var record identity.PrivacyExportSealedManifestRecordV1
	if err := json.Unmarshal(manifestWire, &record); err != nil {
		t.Fatal(err)
	}
	manifest, err := evidence[0].VerifyExportManifestV1(*retained.PrivacyExport, record)
	if err != nil || record.Digest != sealed.ManifestDigest || !bytes.Equal(manifestDigest, record.Digest[:]) || record.SnapshotDigest != leased.Snapshot.Record().Digest || record.ObjectReferenceDigest != sealed.Reservation.ObjectReferenceDigest || record.EncryptionKeyVersion != 1 || record.ExpiresAtMicroseconds-record.CreatedAtMicroseconds != intent.ArtifactTTL.Microseconds() {
		t.Fatal("native retention manifest lost the original snapshot, exact object, key or expiry", err)
	}
	expected := referenceLocalErasureExpectedPlaintext(t, leased.Snapshot, manifest, identityRow)
	if record.ArchiveDigest != sha256.Sum256(expected) || record.ArchiveByteLength != uint64(len(expected)) {
		t.Fatal("real sealed archive differs from independently captured exact public bytes")
	}
	// Retained Seal recovery decrypts and authenticates the real ciphertext;
	// comparing only an admission-side plaintext digest would not prove its bytes.
	reopenedSealer, err := reference.NewLocalPrivacyExportSealer(sealerConfig)
	if err != nil {
		t.Fatal(err)
	}
	recovered, err := reopenedSealer.Seal(ctx, lease, object, 1)
	recoveredRecord, valid := recovered.Record()
	if err != nil || !valid || recoveredRecord != sealed {
		t.Fatal("fresh sealer did not authenticate the retained original ciphertext", err)
	}
	after, readErr := root.ReadFile(filename)
	afterInfo, statErr := root.Stat(filename)
	if readErr != nil || statErr != nil || !bytes.Equal(after, ciphertext) || !os.SameFile(info, afterInfo) {
		t.Fatal("seal recovery replaced the original ciphertext", readErr, statErr)
	}
	publication, err := store.PublishObject(ctx, lease, seal)
	published, valid := publication.Record()
	if err != nil || !valid || published.State != "published" || published.PublishedAt.Before(sealed.SealedAt) || published.ErasureOperationID != "" || published.ErasureGeneration != 0 {
		t.Fatal("exact locally sealed object did not become a genuine native ready publication", err)
	}
	observedArchive, err := kernel.ObservePrivacyDownloadArchive(ctx, f.pool, evidence, job, leased.Generation)
	observedObject, observedCiphertext, ready := observedArchive.StorageBinding()
	if err != nil || !ready || observedObject != object || observedCiphertext != sealed.Ciphertext || observedArchive.Manifest().Record().Digest != record.Digest {
		t.Fatal("primary ready observation does not retain the exact real sealed object", err)
	}
	if files, err := fs.ReadDir(staging.FS(), "."); err != nil || len(files) != 0 {
		t.Fatal("real local sealer retained private staging files", err)
	}
	return referenceLocalErasureArchive{Job: job, Generation: leased.Generation, ObjectID: object, Filename: filename, Ciphertext: ciphertext, Store: store,
		Lease: lease, Seal: seal, Manifest: record}
}

func referenceLocalErasureRisk(t *testing.T, f liveStores, c reference.StoreConfiguration) risk.Evaluator {
	t.Helper()
	a := c.DurableAdmission
	store, err := riskpg.NewDurableCounterStore(riskpg.DurableCounterConfig{Pool: f.pool, Schema: a.Schema, Namespace: a.Namespace,
		Policy: a.Policy, Keys: a.Keys, ReplayKey: a.ReplayKey, Tenants: a.Tenants, MaximumRecords: a.MaximumRecords, Timeout: a.Timeout})
	if err != nil {
		t.Fatal(err)
	}
	counters, err := risk.NewCounterCoordinator(risk.CounterCoordinatorConfig{Policy: a.Policy, Keys: a.Keys, Store: store, Clock: time.Now, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	sink, err := auditpg.New(f.pool.Raw(), auditpg.Config{})
	if err != nil {
		t.Fatal(err)
	}
	evaluator, err := risk.NewEvaluator(risk.EvaluatorConfig{Policy: a.Policy, Counters: &counters, Clock: time.Now, Timeout: 2 * time.Second,
		DecisionAudit: &risk.DecisionAuditConfig{PolicyID: c.OTP.RiskPolicyID, Timeout: time.Second,
			Delivery: audit.RecorderConfig{Sink: sink, Mode: audit.DeliveryFailClosed}, OnLoss: func(context.Context, risk.DecisionDelivery) error { return nil }}})
	if err != nil {
		t.Fatal(err)
	}
	return evaluator
}

// This oracle captures the real identity fields independently of the producer,
// and constructs the reduced portable V1 document without its production writer.
func referenceLocalErasureExpectedPlaintext(t *testing.T, snapshot identity.PrivacyExportSnapshotV1, sealed identity.PrivacyExportSealedManifestV1, identityRow []byte) []byte {
	t.Helper()
	s, m := snapshot.Record(), sealed.Record()
	if !snapshot.Valid() || !sealed.Valid() || len(s.Contributors) != 23 || len(m.Fragments) != len(s.Contributors) {
		t.Fatal("portable oracle requires the original full authenticated contributor vector")
	}
	type fragmentReceipt struct {
		ContributorID  string                                       `json:"contributor_id"`
		Classification identity.PrivacyExportFragmentClassification `json:"classification"`
		SHA256         string                                       `json:"sha256"`
	}
	type omission struct {
		Category string `json:"category"`
		Reason   string `json:"reason"`
	}
	metadata := struct {
		ExportID    identity.PrivacyExportJobID `json:"export_id"`
		CapturedAt  string                      `json:"captured_at"`
		Included    []string                    `json:"included"`
		Omitted     []omission                  `json:"omitted"`
		Fragments   []fragmentReceipt           `json:"fragments"`
		Limitations []struct{}                  `json:"limitations"`
	}{ExportID: s.ExportID, CapturedAt: time.UnixMicro(s.RequestedAtMicroseconds).UTC().Format(time.RFC3339Nano), Included: []string{"identity"},
		Omitted: []omission{}, Fragments: []fragmentReceipt{}, Limitations: []struct{}{}}
	identityContent := append(append([]byte{'['}, identityRow...), ']')
	for i, contributor := range s.Contributors {
		fragment := m.Fragments[i]
		classification := identity.PrivacyExportFragmentNotApplicable
		var content []byte
		if contributor.ContributorID == "identity" {
			classification, content = identity.PrivacyExportFragmentData, identityContent
		}
		digest := sha256.Sum256(content)
		if fragment.ContributorID != contributor.ContributorID || fragment.Classification != classification || fragment.ContentLength != uint64(len(content)) || fragment.ContentDigest != digest || fragment.RequestedCheckpoint != contributor.Checkpoint || fragment.ObservedCheckpoint != contributor.Checkpoint {
			t.Fatal("sealed fragment differs from the original real identity or explicit absent-owner fixture")
		}
		metadata.Fragments = append(metadata.Fragments, fragmentReceipt{ContributorID: contributor.ContributorID, Classification: classification, SHA256: hex.EncodeToString(digest[:])})
	}
	for _, category := range []string{"accounts", "identifiers", "sessions", "devices", "organizations", "memberships", "consents"} {
		metadata.Omitted = append(metadata.Omitted, omission{Category: category, Reason: "not-applicable"})
	}
	wire, err := json.Marshal(metadata)
	if err != nil {
		t.Fatal(err)
	}
	var expected bytes.Buffer
	expected.WriteString(`{"format":"identity-portable-json-v1","schema_version":1,"identity":[`)
	expected.Write(identityRow)
	expected.WriteString(`],"accounts":[],"identifiers":[],"sessions":[],"devices":[],"organizations":[],"memberships":[],"consents":[],"manifest":`)
	expected.Write(wire)
	expected.WriteByte('}')
	return expected.Bytes()
}
