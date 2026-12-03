//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io/fs"
	"testing"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	"github.com/faustbrian/go-capability/v2"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	database "github.com/faustbrian/go-postgres"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
	outboxpg "github.com/faustbrian/go-transactional-outbox/v2/postgres"
	"github.com/jackc/pgx/v5/stdlib"
)

// TestReferencePrivacyExportNativeAtomicity is a real adapter component test,
// not the public fresh-human ceremony. Policy, session freshness and the full
// projection graph are narrow test inputs; capability, audit, user, job,
// fragments, epoch and command storage use the actual PostgreSQL owners.
func TestReferencePrivacyExportNativeAtomicity(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	f := newLiveStoresProfile(t, ctx, false, true)
	installPrivacyExportComponentSchema(t, ctx, f)
	const proofIssuer = "https://identity.example.test"
	signingMaterial := bytes.Repeat([]byte{74}, 32)
	signer, err := capability.NewHMACSHA256Signer("reference-privacy-v1", signingMaterial)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := capability.NewHMACSHA256Verifier(signingMaterial)
	if err != nil {
		t.Fatal(err)
	}
	trust, err := capability.NewKeySet([]capability.Key{{Issuer: proofIssuer, ID: "reference-privacy-v1", Verifier: verifier}})
	if err != nil {
		t.Fatal(err)
	}
	crypto := capability.ServiceConfig{Issuer: proofIssuer, Signer: signer, Resolver: trust, Clock: time.Now, Limits: capability.DefaultLimits()}
	config := capabilitypg.IssuerConfig{Crypto: crypto, Audience: "reference-privacy", CurrentReplayKeyVersion: 1,
		RetainedReplayKeys: map[uint32][32]byte{1: {75}}, PreparationTimeout: time.Second}
	issuer, err := capabilitypg.NewIssuer(config)
	if err != nil {
		t.Fatal(err)
	}
	capabilities, err := capability.NewService(crypto)
	if err != nil {
		t.Fatal(err)
	}
	domain, err := kernel.NewRepository(f.pool, kernel.Config{MaximumDuration: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		t.Fatal(err)
	}
	lifecycle, err := lifecyclepg.NewContributor()
	if err != nil {
		t.Fatal(err)
	}
	coordConfig := kernel.CoordinatorConfig{MaximumDuration: 3 * time.Second, LeaseDuration: 3 * time.Second,
		CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {76}}, TrackLifecyclePositions: true}
	creationRegistry, err := kernel.NewContributorRegistry([]kernel.Contributor{domain, audits, lifecycle, issuer})
	if err != nil {
		t.Fatal(err)
	}
	creation, err := kernel.NewCoordinator(f.pool, creationRegistry, coordConfig)
	if err != nil {
		t.Fatal(err)
	}
	commandID, _ := identity.NewCommandID()
	tenantID, _ := identity.NewSubjectID()
	userID, _ := identity.NewSubjectID()
	intent := identity.PrivacyExportRequestCommand{Binding: identity.CommandBinding{CommandID: commandID,
		TenantID: identity.TenantID(tenantID), UserID: identity.UserID(userID), ActorID: identity.ActorID(userID), ActorKind: authorization.SubjectUser,
		OperationID: "identity.privacy-export.request", PolicyID: "reference-privacy", PolicyVersion: 1, SchemaID: "identity-privacy-export", SchemaVersion: 1, CorrelationID: string(commandID)},
		ExpectedIdentityVersion: 1, ExpectedAuthorityVersion: 1, ExpectedPrivacyEpoch: 1, SessionID: "component-session", SessionVersion: 1,
		MaximumBytes: 1 << 20, ArtifactTTL: time.Hour}
	checker := &privacyComponentSession{binding: intent.Binding, denyOnCheck: 3}
	contributors := []kernel.Contributor{domain, audits, issuer, capabilitypg.NewParticipant(), checker}
	for i, owner := range identity.PrivacyExportContributorsV1() {
		projection := identity.PrivacyExportSubjectJournalV1
		if i == 0 {
			projection = identity.PrivacyExportStagedSubjectV1
		}
		intent.Projections = append(intent.Projections, identity.PrivacyExportProjectionSpecV1{ContributorID: owner, ProjectionID: projection})
		contributors = append(contributors, &privacyComponentProjection{owner: owner})
	}
	proof, grant, _ := issueNativePrivacyExportComponentProof(t, ctx, f.pool, domain, creationRegistry, creation, issuer, config, intent)
	registry, err := kernel.NewContributorRegistry(contributors)
	if err != nil {
		t.Fatal(err)
	}
	fault := &completionCommitFault{privacyExport: true}
	faultPool, err := database.New(ctx, database.Config{DSN: f.pool.Raw().Config().ConnConfig.ConnString(), MaxConns: 2,
		Configure: func(config *database.PoolConfig) error { config.ConnConfig.DialFunc = fault.dial; return nil }})
	if err != nil {
		t.Fatal("could not construct isolated privacy transport", err)
	}
	t.Cleanup(func() {
		cleanup, done := context.WithTimeout(context.Background(), 3*time.Second)
		defer done()
		if err := faultPool.Close(cleanup); err != nil {
			t.Error("could not close isolated privacy transport")
		}
	})
	coordinator, err := kernel.NewCoordinator(faultPool, registry, coordConfig)
	if err != nil {
		t.Fatal(err)
	}
	evidenceKey, err := identity.NewPrivacyExportEvidenceKey(1, [32]byte{77})
	if err != nil {
		t.Fatal(err)
	}
	owner, err := kernel.NewPrivacyExportUnitOfWork(coordinator, kernel.PrivacyExportUnitOfWorkConfig{EvidenceKey: evidenceKey,
		WrappingKeyReference: "reference-privacy-v1", WrappingKeys: map[string][]byte{"reference-privacy-v1": bytes.Repeat([]byte{78}, 32)}, RetentionPolicyVersion: 1})
	if err != nil {
		t.Fatal("native privacy owner construction failed", err)
	}
	policy, err := authorization.NewDecisionService(privacyComponentPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	redact := func(_ context.Context, in identity.RedactionPolicyInput) (identity.RedactionPolicyDecision, error) {
		return identity.RedactionPolicyDecision{VisibleFields: in.Fields, PolicyID: "reference-privacy", PolicyVersion: 1, Reason: "owner"}, nil
	}
	service, err := identity.NewPrivacyExportService(owner, capabilities, policy, redact, identity.PrivacyExportConfig{
		Query: identity.UserQueryConfig{Clock: clock.System{}, MaximumDuration: 3 * time.Second, PolicyID: "reference-privacy", PolicyVersion: 1,
			RedactionReasons: []identity.PolicyReason{"owner"}, ValidateCanonicalUserID: func(_ context.Context, id identity.UserID) error {
				_, err := identity.ParseSubjectID(string(id))
				return err
			}},
		ProofIssuer: proofIssuer, ProofAudience: config.Audience, MaximumProofAge: time.Minute, EvidenceKeys: []identity.PrivacyExportEvidenceKey{evidenceKey}})
	if err != nil {
		t.Fatal(err)
	}
	scope := authorization.DecisionContext{PolicyRevision: 1, Request: authorization.Request{Tenant: authorization.TenantID(tenantID),
		Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(userID)}, Action: "identity.privacy-export.request",
		Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(userID)}}}
	request := identity.PrivacyExportRequest{Intent: intent, Proof: proof, ActorScope: scope}
	commandBytes, _ := base64.RawURLEncoding.DecodeString(string(commandID))
	assertState := func(expected [6]int, state string, uses int) {
		t.Helper()
		var found [6]int
		var persistedState string
		var persistedUses int
		err := f.pool.Raw().QueryRow(ctx, `SELECT
		 (SELECT privacy_epoch::int FROM identity.users WHERE tenant_id=$1 AND user_id=$2),
		 (SELECT count(*) FROM identity.privacy_export_jobs WHERE tenant_id=$1 AND user_id=$2),
		 (SELECT count(*) FROM identity.privacy_export_fragments WHERE tenant_id=$1 AND user_id=$2),
		 (SELECT count(*) FROM audit.identity_command_bindings WHERE tenant_id=$1 AND command_id=$3),
		 (SELECT count(*) FROM identity.commands WHERE tenant_id=$1 AND command_id=$3),
		 (SELECT count(*) FROM identity.identity_command_id_claims WHERE tenant_id=$1 AND command_id=$3), state, uses
		 FROM public.capability_identity_one_use WHERE tenant_id=$1 AND capability_id=$4`, string(tenantID), string(userID), commandBytes, grant.Payload().ID).
			Scan(&found[0], &found[1], &found[2], &found[3], &found[4], &found[5], &persistedState, &persistedUses)
		if err != nil || found != expected || persistedState != state || persistedUses != uses {
			t.Fatalf("native privacy effect set differs: %v / %s / %d: %v", found, persistedState, persistedUses, err)
		}
	}
	denied, err := service.Request(ctx, request)
	if err == nil || denied.CommitOutcome != identity.CommitOutcomeNotCommitted || denied.ExportID != "" || checker.checks != 3 {
		t.Fatal("late current-session denial did not produce a proved rollback", denied.CommitOutcome, checker.checks, err)
	}
	assertState([6]int{1, 0, 0, 0, 0, 0}, "issued", 0)
	checker.denyOnCheck = 0
	fault.armed.Store(true)
	uncertain, err := service.Request(ctx, request)
	var unknown identity.UnknownCommitError
	if !fault.hit.Load() || !errors.As(err, &unknown) || uncertain.CommitOutcome != identity.CommitOutcomeUnknown || uncertain.ExportID != "" {
		t.Fatal("lost acknowledgement did not return scoped Unknown", uncertain.CommitOutcome, err)
	}
	committed, err := service.Recover(ctx, identity.PrivacyExportRecoveryRequest{Intent: intent, ActorScope: scope})
	if err != nil || committed.CommitOutcome != identity.CommitOutcomeCommitted || committed.Status != identity.PrivacyExportQueued || committed.ExportID == "" {
		t.Fatal("queued native privacy request did not commit", committed.CommitOutcome, err)
	}
	assertState([6]int{2, 1, 2, 1, 1, 1}, "finalized", 1)
	for i := 0; i < 2; i++ {
		var observed identity.PrivacyExportResult
		if i == 0 {
			observed, err = service.Request(ctx, request)
		} else {
			observed, err = service.Recover(ctx, identity.PrivacyExportRecoveryRequest{Intent: intent, ActorScope: scope})
		}
		if err != nil || observed != committed {
			t.Fatal("exact native privacy observation did not retain the original commit", err)
		}
	}
	checker.denyOnCheck = checker.checks + 1
	denied, err = service.Recover(ctx, identity.PrivacyExportRecoveryRequest{Intent: intent, ActorScope: scope})
	if err == nil || denied.ExportID != "" {
		t.Fatal("stale session recovered queued export metadata")
	}
	assertState([6]int{2, 1, 2, 1, 1, 1}, "finalized", 1)
}

type privacyComponentSession struct {
	binding             identity.CommandBinding
	checks, denyOnCheck int
}

func (*privacyComponentSession) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "identity/session/postgres", ContractID: "identity.session.store", Version: 1}
}

func (s *privacyComponentSession) CheckPrivacyExport(ctx context.Context, work kernel.PrivacyExportAdmissionWork) error {
	s.checks++
	command, _, err := work.Command(s)
	if err != nil || command.Binding != s.binding || command.SessionID != "component-session" || command.SessionVersion != 1 || s.checks == s.denyOnCheck {
		return identity.ForbiddenError{}
	}
	return ctx.Err()
}

type privacyComponentProjection struct{ owner string }

func (p *privacyComponentProjection) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: p.owner, ContractID: p.owner + "/privacy-cut-v1", Version: 1}
}

func (p *privacyComponentProjection) CapturePrivacyExportCut(_ context.Context, work kernel.PrivacyExportCutWork) (uint64, error) {
	_, _, _, err := work.Scope(p)
	return 1, err
}

func (p *privacyComponentProjection) CapturePrivacyExportFragment(ctx context.Context, work kernel.PrivacyExportFragmentWork) (kernel.PrivacyExportFragmentCapture, error) {
	return kernel.PrivacyExportFragmentCapture{Position: 1, Classification: identity.PrivacyExportFragmentData}, work.Stage(ctx, p, []byte(`{"sample":"component-test"}`))
}

type privacyComponentPolicy struct{}

func (privacyComponentPolicy) Decide(ctx context.Context, r authorization.Request) (authorization.Decision, error) {
	if r.Action == "identity.privacy-export.request" && r.Subject.Kind == authorization.SubjectUser && string(r.Subject.ID) == string(r.Resource.ID) {
		return authorization.Decision{Outcome: authorization.Allow, Revision: 1}, ctx.Err()
	}
	return authorization.Decision{Outcome: authorization.Deny, Revision: 1}, ctx.Err()
}

func installPrivacyExportComponentSchema(t *testing.T, ctx context.Context, f liveStores) {
	t.Helper()
	db := stdlib.OpenDBFromPool(f.pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	var source migrations.Source = kernel.StatusMigrationSource{Base: kernel.MigrationSource{}, Version: 10}
	source = kernel.PrivacyExportMigrationSource{Base: source, Version: 11}
	source = kernel.PrivacyExportJobMigrationSource{Base: source, Version: 12}
	source = kernel.LifecyclePositionMigrationSource{Base: source, Version: 13}
	source = kernel.PrivacyExportFragmentMigrationSource{Base: source, Version: 14}
	runner, err := migrations.NewRunner(source, backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal(err)
	}
	for _, owner := range []struct {
		name      string
		source    fs.FS
		preflight string
	}{
		{"audit", auditpg.Migrations(), auditpg.FreshInstallPreflightSQL()}, {"outbox", outboxpg.Migrations(), ""},
		{"identity_outbox", lifecyclepg.Migrations(), ""}, {"capability_identity", capabilitypg.Migrations(), ""},
	} {
		source, err := migrations.NewFSSource(fixtureMigrationFiles{owner.source}, ".")
		if err != nil {
			t.Fatal(err)
		}
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		owned, err := backend.ForNamespace(owner.name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := owned.InstallFresh(ctx, history, owner.preflight); err != nil {
			t.Fatal("native privacy participant migration", owner.name, err)
		}
	}
}
