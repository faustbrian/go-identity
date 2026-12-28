//go:build integration

package passwordintegration_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	"github.com/faustbrian/go-capability/v2"
	"github.com/faustbrian/go-clock"
	"github.com/faustbrian/go-identity"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	"github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
)

func TestNativePrivacyExportQueueFromPasswordIntegration(t *testing.T) {
	testIsolatedPrimaryPasswordCredentialIntegration(t, "", "privacy-export-queue")
}

func TestNativePrivacyExportLocaleJournalIntegration(t *testing.T) {
	testIsolatedPrimaryPasswordCredentialIntegration(t, "", nativePrivacyLocaleJournalProfile)
}

func installNativePrivacyQueueHistory(t *testing.T, ctx context.Context, pool *database.Pool, profile string) {
	t.Helper()
	const first = 410
	var source migrations.Source = kernel.StatusMigrationSource{Base: kernel.MigrationSource{}, Version: 10}
	source = kernel.PrivacyExportMigrationSource{Base: source, Version: first}
	source = kernel.PrivacyExportJobMigrationSource{Base: source, Version: first + 1}
	source = kernel.LifecyclePositionMigrationSource{Base: source, Version: first + 2}
	source = kernel.PrivacyExportFragmentMigrationSource{Base: source, Version: first + 3}
	if nativePrivacyWorkerProfile(profile) {
		source = kernel.PrivacyExportWorkerMigrationSource{Base: source, Version: first + 4, ValidationVersion: first + 5}
	}
	if profile == nativePrivacyDownloadIssueProfile || profile == nativePrivacyLocalSealProfile {
		source = kernel.PrivacyExportObjectMigrationSource{Base: source, Version: first + 6}
		source = kernel.PrivacyExportObjectSealMigrationSource{Base: source, Version: first + 7, ValidationVersion: first + 8}
		source = kernel.PrivacyExportObjectPublicationMigrationSource{Base: source, Version: first + 9, ValidationVersion: first + 10}
		source = kernel.PreparationMigrationSource{Base: source, Version: first + 11}
		source = kernel.AdmissionPreparationMigrationSource{Base: source, Version: first + 12}
		source = kernel.CounterPreparationMigrationSource{Base: source, Version: first + 13}
		source = kernel.PrivacyExportObjectCancellationMigrationSource{Base: source, Version: first + 14, ValidationVersion: first + 15}
	}
	history, err := source.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, migration := range history {
		if migration.Version() >= first {
			if _, err := pool.Raw().Exec(ctx, migration.UpSQL()); err != nil {
				t.Fatal("privacy history migration failed", migration.Version(), err)
			}
		}
	}
}

// Test projection owners provide a fixed cut. The password, session,
// capability, queue, audit and export receipt all use real native owners.
func proveNativePrivacyQueueFromPassword(t *testing.T, ctx context.Context, pool *database.Pool, config passwordpg.ReauthenticationConfig, issuer *capabilitypg.Issuer, crypto capability.ServiceConfig, intent identity.PrivacyExportRequestCommand, proof capability.Proof, primary passwordpg.ReauthenticationRequest, profile string) {
	t.Helper()
	domain, err := kernel.NewRepository(pool, kernel.Config{MaximumDuration: config.Repository.MaximumDuration})
	if err != nil {
		t.Fatal(err)
	}
	audit, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := sessionpg.NewRepositoryWithPrivacyExportAdmission(pool, config.Session, sessionpg.PrivacyExportAdmissionConfig(config.Profile))
	if err != nil {
		t.Fatal(err)
	}
	owners := []kernel.Contributor{domain, audit, issuer, capabilitypg.NewParticipant(), sessions}
	localSeal := profile == nativePrivacyLocalSealProfile
	staged := &freshPrivacyQueueTestCut{owner: intent.Projections[0].ContributorID, denyFragment: true, portableAbsent: localSeal}
	var originalSession nativePrivacySessionWitness
	var originalPasskey nativePrivacyPasskeyWitness
	var originalConsent nativePrivacyConsentWitness
	var proveTOTPCapture func(identity.PrivacyExportEvidenceKey, identity.PrivacyExportJobID)
	if profile == nativePrivacyLocaleJournalProfile {
		ordinary, anonymous := prepareNativePrivacyPartitionedSessions(t, ctx, pool, config.Session, intent)
		owners = append(owners, ordinary, anonymous)
	}
	for _, projection := range intent.Projections {
		if profile == nativePrivacyTOTPCaptureProfile && projection.ContributorID == "identity/mfa" {
			owner, witness := prepareNativePrivacyTOTPCapture(t, ctx, pool, intent)
			owners = append(owners, owner)
			proveTOTPCapture = func(key identity.PrivacyExportEvidenceKey, exportID identity.PrivacyExportJobID) {
				proveNativePrivacyTOTPCapture(t, ctx, pool, key, intent, exportID, witness)
			}
			continue
		}
		if (profile == nativePrivacyLocaleJournalProfile || localSeal) && projection.ContributorID == "identity/i18n" {
			owners = append(owners, prepareNativePrivacyLocaleJournal(t, ctx, pool, intent.Binding.TenantID, intent.Binding.UserID))
			continue
		}
		if localSeal && projection.ContributorID == "identity" {
			owners = append(owners, kernel.NewIdentityPrivacyExportContributor())
			continue
		}
		if profile == nativePrivacyLocaleJournalProfile && (projection.ContributorID == "identity/session" || projection.ContributorID == "identity/anonymous") {
			if projection.ContributorID == "identity/session" {
				originalSession = captureNativePrivacySessionWitness(t, ctx, pool, intent)
			}
			continue
		}
		if profile == nativePrivacyLocaleJournalProfile && projection.ContributorID == "passkey" {
			passkeyExport, witness := prepareNativePrivacyPasskeyJournal(t, ctx, pool, intent.Binding.TenantID, intent.Binding.UserID)
			owners = append(owners, passkeyExport)
			originalPasskey = witness
			continue
		}
		if profile == nativePrivacyLocaleJournalProfile && projection.ContributorID == "oauth-server" {
			consentExport, witness := prepareNativePrivacyConsentJournal(t, ctx, pool, intent.Binding.TenantID, intent.Binding.UserID)
			owners = append(owners, consentExport)
			originalConsent = witness
			continue
		}
		if projection.ContributorID == staged.owner {
			owners = append(owners, staged)
			continue
		}
		owners = append(owners, &freshPrivacyQueueTestCut{owner: projection.ContributorID, portableAbsent: localSeal})
	}
	registry, err := kernel.NewContributorRegistry(owners)
	if err != nil {
		t.Fatal(err)
	}
	fault := &reauthenticationCommitFault{marker: []byte("INSERT INTO identity.privacy_export_jobs")}
	fault.hit.Store(true) // Arm only once the intended rollback has been observed.
	faultPool, err := database.Connect(ctx, database.Config{DSN: pool.Raw().Config().ConnConfig.ConnString(), MaxConns: 2, Configure: func(config *database.PoolConfig) error {
		config.ConnConfig.DialFunc = fault.dial
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := kernel.ResolveIssuancePrivacy(ctx, faultPool); err != nil {
		t.Fatal("resolve issuance privacy", err)
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if err := faultPool.Close(cleanup); err != nil {
			t.Error("could not close acknowledgement fault pool")
		}
	})
	coordinator, err := kernel.NewCoordinator(faultPool, registry, config.Coordinator)
	if err != nil {
		t.Fatal(err)
	}
	key, err := identity.NewPrivacyExportEvidenceKey(1, [32]byte{89})
	if err != nil {
		t.Fatal(err)
	}
	native, err := kernel.NewPrivacyExportUnitOfWork(coordinator, kernel.PrivacyExportUnitOfWorkConfig{
		EvidenceKey: key, RetentionPolicyVersion: 1, WrappingKeyReference: "fresh-privacy-queue-test",
		WrappingKeys: map[string][]byte{"fresh-privacy-queue-test": bytes.Repeat([]byte{80}, 32)},
	})
	if err != nil {
		t.Fatal(err)
	}
	caps, err := capability.NewService(crypto)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := authorization.NewDecisionService(freshPrivacyQueueTestPolicy{revision: authorization.Revision(intent.Binding.PolicyVersion)})
	if err != nil {
		t.Fatal(err)
	}
	redact := func(_ context.Context, input identity.RedactionPolicyInput) (identity.RedactionPolicyDecision, error) {
		return identity.RedactionPolicyDecision{VisibleFields: input.Fields, PolicyID: intent.Binding.PolicyID, PolicyVersion: intent.Binding.PolicyVersion, Reason: "owner"}, nil
	}
	service, err := identity.NewPrivacyExportService(native, caps, policy, redact, identity.PrivacyExportConfig{
		Query: identity.UserQueryConfig{
			Clock: clock.System{}, MaximumDuration: 3 * time.Second, PolicyID: intent.Binding.PolicyID, PolicyVersion: intent.Binding.PolicyVersion,
			RedactionReasons: []identity.PolicyReason{"owner"}, ValidateCanonicalUserID: func(_ context.Context, user identity.UserID) error {
				_, err := identity.ParseSubjectID(string(user))
				return err
			},
		},
		ProofIssuer: crypto.Issuer, ProofAudience: config.PrivacyExport.Audience, MaximumProofAge: 5 * time.Minute,
		EvidenceKeys: []identity.PrivacyExportEvidenceKey{key},
	})
	if err != nil {
		t.Fatal(err)
	}
	scope := primary.Caller.Clone()
	scope.PolicyRevision = authorization.Revision(intent.Binding.PolicyVersion)
	scope.Request.Tenant = authorization.TenantID(intent.Binding.TenantID)
	scope.Request.Action = authorization.Action(intent.Binding.OperationID)
	scope.Request.Resource = authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(intent.Binding.UserID)}
	request := identity.PrivacyExportRequest{Intent: intent, Proof: proof, ActorScope: scope}
	grant, _, _, err := issuer.ValidateIssuedProof(ctx, pool, proof, capability.Purpose(intent.Binding.OperationID))
	if err != nil {
		t.Fatal("original unused child origin unavailable", err)
	}
	commandID, err := base64.RawURLEncoding.Strict().DecodeString(string(intent.Binding.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	readEffects := func(wantUses, wantJobs, wantFragments, wantEpoch int) {
		t.Helper()
		var uses, jobs, fragments, epoch, audits, commands, claims int
		if err := pool.Raw().QueryRow(ctx, `SELECT uses,
(SELECT count(*) FROM identity.privacy_export_jobs WHERE tenant_id=$1 AND user_id=$2),
(SELECT count(*) FROM identity.privacy_export_fragments WHERE tenant_id=$1 AND user_id=$2),
(SELECT privacy_epoch::int FROM identity.users WHERE tenant_id=$1 AND user_id=$2),
(SELECT count(*) FROM audit.identity_command_bindings WHERE tenant_id=$1 AND command_id=$4),
(SELECT count(*) FROM identity.commands WHERE tenant_id=$1 AND command_id=$4),
(SELECT count(*) FROM identity.identity_command_id_claims WHERE tenant_id=$1 AND command_id=$4)
FROM public.capability_identity_one_use WHERE tenant_id=$1 AND capability_id=$3`, string(intent.Binding.TenantID), string(intent.Binding.UserID), grant.Payload().ID, commandID).Scan(&uses, &jobs, &fragments, &epoch, &audits, &commands, &claims); err != nil || uses != wantUses || jobs != wantJobs || fragments != wantFragments || epoch != wantEpoch || audits != wantJobs || commands != wantJobs || claims != wantJobs {
			t.Fatal("unexpected privacy effect set", uses, jobs, fragments, epoch, audits, commands, claims, err)
		}
	}
	var proveLocalSealDownload func(identity.PrivacyExportJobID)
	if localSeal {
		expected := captureNativePrivacyLocalSealExpected(t, ctx, pool, intent)
		proveLocalSealDownload = func(exportID identity.PrivacyExportJobID) {
			artifact := proveNativePrivacyLocalSeal(t, ctx, pool, key, intent, exportID, registry)
			consumer := newNativePrivacyDownloadConsumer(t)
			browser := prepareNativePrivacyDownloadBrowser(t, ctx, pool, config, primary, issuer, key, intent, exportID, consumer.origin())
			csrfWire, err := browser.issue.CSRF.Reveal()
			if err != nil {
				t.Fatal("reveal the original session synchronizer", err)
			}
			proveNativePrivacyLocalSealDownload(t, ctx, pool, browser.issuer, browser.status, browser.config, browser.issue, artifact, expected, primary.Session.Token(), csrfWire, consumer)
		}
	}
	denied, err := service.Request(ctx, request)
	if err == nil || denied.CommitOutcome != identity.CommitOutcomeNotCommitted || denied.ExportID != "" || staged.fragmentCalls != 1 {
		t.Fatal("failure after fragment staging did not roll back", err, denied.CommitOutcome)
	}
	readEffects(0, 0, 0, 1)
	staged.denyFragment = false
	fault.hit.Store(false)
	unknown, err := service.Request(ctx, request)
	var ambiguous identity.UnknownCommitError
	if !fault.hit.Load() || !errors.As(err, &ambiguous) || unknown.CommitOutcome != identity.CommitOutcomeUnknown || unknown.ExportID != "" {
		t.Fatal("lost acknowledgement did not retain an unknown outcome", err, unknown.CommitOutcome)
	}
	query := identity.PrivacyExportRecoveryRequest{Intent: intent, ActorScope: scope}
	queued, err := service.Recover(ctx, query)
	if err != nil || queued.Status != identity.PrivacyExportQueued || queued.CommitOutcome != identity.CommitOutcomeCommitted || queued.ExportID == "" {
		t.Fatal("real password proof did not recover its original queued export", err, queued.CommitOutcome)
	}
	if repeated, err := service.Request(ctx, request); err != nil || repeated != queued {
		t.Fatal("exact replay changed the queued export", err)
	}
	wantFragments := 2
	if profile == nativePrivacyLocaleJournalProfile {
		// The actual empty anonymous partition retains one encrypted header.
		wantFragments = 9
	}
	if profile == nativePrivacyTOTPCaptureProfile {
		wantFragments = 4
	}
	if localSeal {
		// One envelope per staged owner, plus a chunk for real identity data;
		// the real locale owner uses its historical journal instead.
		wantFragments = len(intent.Projections)
	}
	readEffects(1, 1, wantFragments, 2)
	if profile == nativePrivacyDownloadIssueProfile {
		admission, err := native.RecoverPrivacyExport(ctx, intent)
		if err != nil || admission.PrivacyExport == nil || admission.PrivacyExport.Snapshot.ExportID != queued.ExportID {
			t.Fatal("original committed admission was not available to the worker", err)
		}
		publication, manifest, ciphertext := publishNativePrivacyDownloadArtifact(t, ctx, pool, key, *admission.PrivacyExport)
		proveNativePrivacyDownloadIssue(t, ctx, pool, config, primary, issuer, key, intent, publication, manifest, ciphertext)
	}
	if proveLocalSealDownload != nil {
		proveLocalSealDownload(queued.ExportID)
	}
	if proveTOTPCapture != nil {
		proveTOTPCapture(key, queued.ExportID)
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE reauth_sessions.sessions SET state='revoked' WHERE session_id=$1`, intent.SessionID); err != nil {
		t.Fatal("could not revoke the fixture session", err)
	}
	if stale, err := service.Recover(ctx, query); err == nil || stale.ExportID != "" {
		t.Fatal("revoked native session recovered export metadata")
	}
	readEffects(1, 1, wantFragments, 2)
	if profile == nativePrivacyLocaleJournalProfile {
		t.Run("worker retains the original locale session passkey and consent after live changes", func(t *testing.T) {
			proveNativePrivacyLocaleJournal(t, ctx, pool, key, intent, queued.ExportID, registry, originalSession, originalPasskey, originalConsent)
		})
	}
	switch profile {
	case nativePrivacyWorkerRaceProfile:
		proveNativePrivacyWorkerLease(t, ctx, pool, key, intent, queued.ExportID)
	case nativePrivacyWorkerLostAckProfile:
		proveNativePrivacyWorkerLeaseLostAck(t, ctx, pool, key, intent, queued.ExportID)
	}
}

type freshPrivacyQueueTestCut struct {
	owner          string
	denyFragment   bool
	fragmentCalls  int
	portableAbsent bool
}

func (c *freshPrivacyQueueTestCut) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: c.owner, ContractID: c.owner + "/privacy-cut-v1", Version: 1}
}

func (c *freshPrivacyQueueTestCut) CapturePrivacyExportCut(_ context.Context, work kernel.PrivacyExportCutWork) (uint64, error) {
	_, _, _, err := work.Scope(c)
	return 1, err
}

func (c *freshPrivacyQueueTestCut) CapturePrivacyExportFragment(ctx context.Context, work kernel.PrivacyExportFragmentWork) (kernel.PrivacyExportFragmentCapture, error) {
	c.fragmentCalls++
	if c.portableAbsent && !c.denyFragment {
		if _, _, _, err := work.Scope(c); err != nil {
			return kernel.PrivacyExportFragmentCapture{}, err
		}
		return kernel.PrivacyExportFragmentCapture{Position: 1, Classification: identity.PrivacyExportFragmentNotApplicable}, nil
	}
	if err := work.Stage(ctx, c, []byte(`{"sample":"fresh-password-queue"}`)); err != nil {
		return kernel.PrivacyExportFragmentCapture{}, err
	}
	if c.denyFragment {
		return kernel.PrivacyExportFragmentCapture{}, identity.ForbiddenError{}
	}
	return kernel.PrivacyExportFragmentCapture{Position: 1, Classification: identity.PrivacyExportFragmentData}, nil
}

type freshPrivacyQueueTestPolicy struct{ revision authorization.Revision }

func (p freshPrivacyQueueTestPolicy) Decide(ctx context.Context, _ authorization.Request) (authorization.Decision, error) {
	return authorization.Decision{Outcome: authorization.Allow, Revision: p.revision}, ctx.Err()
}
