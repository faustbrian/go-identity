//go:build integration

package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"os"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

type integrationPrivacyStagedProbe struct {
	*privacyCutProbe
	absent, wrongCut, falseAbsence bool
	overflowAttempts               *int
}

func (p *integrationPrivacyStagedProbe) CapturePrivacyExportCut(_ context.Context, w PrivacyExportCutWork) (uint64, error) {
	_, _, _, err := w.Scope(p)
	return p.position, err
}

func (p *integrationPrivacyStagedProbe) CapturePrivacyExportFragment(ctx context.Context, w PrivacyExportFragmentWork) (PrivacyExportFragmentCapture, error) {
	if p.absent {
		return PrivacyExportFragmentCapture{Position: p.position, Classification: identity.PrivacyExportFragmentNotApplicable}, nil
	}
	rows, err := w.Query(ctx, p, `SELECT content FROM test_privacy_source`)
	if err != nil {
		return PrivacyExportFragmentCapture{}, err
	}
	var content string
	if !rows.Next() || rows.Scan(&content) != nil {
		rows.Close()
		return PrivacyExportFragmentCapture{}, identity.UnavailableError{}
	}
	rows.Close()
	// Separate writes prove ordering without relying on cryptographic fields.
	cut := len(content) / 2
	for _, part := range []string{content[:cut], content[cut:]} {
		if err := w.Stage(ctx, p, []byte(part)); err != nil {
			return PrivacyExportFragmentCapture{}, err
		}
	}
	if p.overflowAttempts != nil {
		// Both contributors fit independently under a valid 1 MiB request;
		// only their combined staged bytes exceed the shared budget.
		(*p.overflowAttempts)++
		if err := w.Stage(ctx, p, bytes.Repeat([]byte{'x'}, 550<<10)); err != nil {
			return PrivacyExportFragmentCapture{}, err
		}
	}
	result := PrivacyExportFragmentCapture{Position: p.position, Classification: identity.PrivacyExportFragmentData}
	if p.wrongCut {
		result.Position++
	}
	if p.falseAbsence {
		result.Classification = identity.PrivacyExportFragmentNotApplicable
	}
	return result, nil
}

// Commits the native command journal beside the component fixture's job so the
// worker exercises the real reconstruction path. This test does not assert
// authorization or audit/proof creation; Reference covers actual admission.
func preparePortableReaderJournal(t *testing.T, ctx context.Context, tx pgx.Tx, command identity.Command) func(identity.PrivacyExportRequestReceipt) {
	t.Helper()
	request, ok := command.RequestPrivacyExport()
	if !ok {
		t.Fatal("privacy command fixture has wrong operation")
	}
	key := [32]byte{1}
	claim, err := prepareClaim(command, key)
	if err != nil {
		t.Fatal(err)
	}
	keys := claimKeys{current: 1, retained: map[uint32][32]byte{1: key}}
	state, err := lockCommandClaim(ctx, tx, claim, keys)
	if err != nil || state != claimNew {
		t.Fatal("reserve privacy fixture claim", err)
	}
	owner := [16]byte{1}
	journal, err := reserveJournal(ctx, tx, claim, state, owner, time.Minute)
	if err != nil {
		t.Fatal("reserve privacy fixture journal", err)
	}
	_, plan := privacyExportRequestPlanFixture(t)
	plan.Audits[0].BindingDigest, err = privacyExportAuditScope(request.Binding)
	if err != nil {
		t.Fatal(err)
	}
	plan.Capability.ProofFingerprint = request.Proof.EnvelopeDigest()
	plan.Capability.CapabilityID = request.Proof.Payload().ID
	plan.Capability.ExpiresAt = request.Proof.Payload().ExpiresAt
	wire, err := encodePrivacyExportRequestPlan(request.Binding, claimFingerprint(key, claim.canonical), plan)
	if err != nil {
		t.Fatal("encode original privacy fixture plan", err)
	}
	id, err := base64.RawURLEncoding.DecodeString(string(request.Binding.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	if tag, err := tx.Exec(ctx, `UPDATE identity.commands SET command_plan=$2 WHERE command_id=$1`, id, wire); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("retain privacy fixture plan", err)
	}
	return func(receipt identity.PrivacyExportRequestReceipt) {
		t.Helper()
		result := identity.CommandResult{Binding: request.Binding, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "fixture-audit", PrivacyExport: &receipt}
		if err := terminalizeJournal(ctx, tx, claim, journal, owner, result, "committed"); err != nil {
			t.Fatal("retain committed privacy result", err)
		}
	}
}

// Tests the private provisional SQL phase, not configured public execution,
// native session/proof consumption, contributor cuts or a runnable export.
func TestPrivacyAllocationIntegration(t *testing.T) {
	runPrivacyAllocationIntegration(t, nil)
}

type privacyAllocationSealedWitness func(*testing.T, context.Context, *database.Pool, *PrivacyExportWorkerStore, PrivacyExportWorkerLease, PrivacyExportWorkerObjectSeal, identity.PrivacyExportSealedManifestRecordV1)

func runPrivacyAllocationIntegration(t *testing.T, afterSeal privacyAllocationSealedWitness) {
	t.Helper()
	dsn := os.Getenv("IDENTITY_POSTGRES_TEST_DSN")
	config, err := pgx.ParseConfig(dsn)
	if dsn == "" || err != nil || config.Host != "127.0.0.1" || config.Database != "identity_test" {
		t.Fatal("explicit disposable loopback identity_test required")
	}
	timeout := 30 * time.Second
	if afterSeal != nil {
		timeout = 17 * time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	admin, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		t.Fatal("disposable cluster unavailable")
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if admin.Close(cleanup) != nil {
			t.Error("admin cleanup failed")
		}
	}()
	id, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	name := "privacy_allocation_" + string(id)
	quoted := pgx.Identifier{name}.Sanitize()
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+quoted); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if _, err := admin.Exec(cleanup, "DROP DATABASE "+quoted); err != nil {
			t.Error("database cleanup failed")
		}
	}()
	config.Database = name
	db := stdlib.OpenDB(*config)
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	base := StatusMigrationSource{Base: MigrationSource{}, Version: 10}
	runner, err := migrations.NewRunner(base, backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal(err)
	}
	const canonical = "AQEBAQEBAQEBAQEBAQEBAQ"
	if _, err := db.ExecContext(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version,authority_version) VALUES($1,$1,'active',3,4),('imported','01ARZ3NDEKTSV4RRFFQ69G5FAV','banned',18446744073709551615,18446744073709551615)`, canonical); err != nil {
		t.Fatal(err)
	}
	privacy := PrivacyExportJobMigrationSource{Base: PrivacyExportMigrationSource{Base: base, Version: 11}, Version: 12}
	fragments := PrivacyExportFragmentMigrationSource{Base: LifecyclePositionMigrationSource{Base: privacy, Version: 13}, Version: 14}
	worker := PrivacyExportWorkerMigrationSource{Base: fragments, Version: 15, ValidationVersion: 16}
	objects := PrivacyExportObjectMigrationSource{Base: worker, Version: 17}
	seals := PrivacyExportObjectSealMigrationSource{Base: objects, Version: 18, ValidationVersion: 19}
	publication := PrivacyExportObjectPublicationMigrationSource{Base: seals, Version: 20, ValidationVersion: 21}
	accounts := AccountMigrationSource{Base: CredentialMigrationSource{Base: publication, Version: 22}, Version: 23}
	oauthIndex := OAuthAccountPrivacyExportMigrationSource{Base: accounts, Version: 24}
	erasure := PrivacyExportErasureAttemptMigrationSource{Base: oauthIndex, Version: 25}
	next, err := migrations.NewRunner(erasure, backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := next.Up(ctx); err != nil {
		t.Fatal("populated privacy upgrade failed", err)
	}
	if _, err := next.Up(ctx); err != nil {
		t.Fatal("migration replay failed", err)
	}
	var imported, status, version, authority, epoch, disposition string
	if err := db.QueryRowContext(ctx, `SELECT user_id,status,version::text,authority_version::text,privacy_epoch::text,privacy_disposition FROM identity.users WHERE tenant_id='imported'`).Scan(&imported, &status, &version, &authority, &epoch, &disposition); err != nil || imported != "01ARZ3NDEKTSV4RRFFQ69G5FAV" || status != "banned" || version != "18446744073709551615" || authority != version || epoch != "1" || disposition != "idle" {
		t.Fatal("migration rewrote existing identity", err)
	}
	pool, err := database.Connect(ctx, database.Config{DSN: dsn, MaxConns: 4, Configure: func(native *database.PoolConfig) error { native.ConnConfig.Database = name; return nil }})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if pool.Close(cleanup) != nil {
			t.Error("pool cleanup failed")
		}
	}()
	request := func() identity.PrivacyExportRequestCommand {
		c := identity.PrivacyExportRequestCommand{Binding: identity.CommandBinding{CommandID: identity.CommandID(canonical), TenantID: identity.TenantID(canonical), UserID: identity.UserID(canonical), ActorID: identity.ActorID(canonical), ActorKind: authorization.SubjectUser, OperationID: "identity.privacy-export.request", PolicyID: "privacy-policy", PolicyVersion: 1, SchemaID: "identity-privacy-export", SchemaVersion: 1, CorrelationID: canonical}, ExpectedIdentityVersion: 3, ExpectedAuthorityVersion: 4, ExpectedPrivacyEpoch: 1, SessionID: "session", SessionVersion: 1, MaximumBytes: 256 << 20, ArtifactTTL: 24 * time.Hour}
		for _, owner := range identity.PrivacyExportContributorsV1() {
			c.Projections = append(c.Projections, identity.PrivacyExportProjectionSpecV1{ContributorID: owner, ProjectionID: identity.PrivacyExportSubjectJournalV1})
		}
		return c
	}
	reset := func() {
		t.Helper()
		if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET status='active',version=3,authority_version=4,privacy_epoch=1,privacy_disposition='idle' WHERE tenant_id=$1 AND user_id=$1`, canonical); err != nil {
			t.Fatal(err)
		}
		// Seed the position owned by prior native Work; this fixture tests
		// capture/storage, not the lifecycle writer or public job admission.
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.lifecycle_positions(tenant_id,user_id,position) VALUES($1,$1,9)
 ON CONFLICT (tenant_id,user_id) DO UPDATE SET position=EXCLUDED.position`, canonical); err != nil {
			t.Fatal(err)
		}
	}
	open := func(t *testing.T, c identity.PrivacyExportRequestCommand) (Work, pgx.Tx) {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		bounded, stop := context.WithTimeout(ctx, time.Second)
		w := Work{state: &workState{tx: tx, ctx: bounded, cancel: stop, binding: c.Binding, generation: 1}}
		t.Cleanup(func() {
			invalidateWork(w)
			cleanup, done := context.WithTimeout(context.Background(), time.Second)
			defer done()
			_ = tx.Rollback(cleanup)
		})
		return w, tx
	}
	readEpoch := func() string {
		t.Helper()
		var got string
		if err := pool.Raw().QueryRow(ctx, `SELECT privacy_epoch::text FROM identity.users WHERE tenant_id=$1 AND user_id=$1`, canonical).Scan(&got); err != nil {
			t.Fatal(err)
		}
		return got
	}
	allocateAndCapture := func(t *testing.T, w Work, c identity.PrivacyExportRequestCommand, capture bool) (privacyAllocation, []identity.PrivacyExportContributorCutV1) {
		t.Helper()
		// Instrument only private phase custody. These synthetic owners do not
		// establish real session authority, fragment provenance or queued admission.
		contributors := []Contributor{&privacyAdmissionProbe{}}
		for i, projection := range c.Projections {
			contributors = append(contributors, &privacyCutProbe{owner: projection.ContributorID, position: math.MaxUint64 - uint64(i)})
		}
		registry, err := NewContributorRegistry(contributors)
		if err != nil {
			t.Fatal(err)
		}
		w.state.registry = registry.state
		if err := runPrivacyExportAdmission(ctx, w, c, false); err != nil {
			t.Fatal(err)
		}
		a, err := allocatePrivacyExport(ctx, w, c)
		if err != nil {
			t.Fatal(err)
		}
		if !capture {
			var cuts []identity.PrivacyExportContributorCutV1
			for i, projection := range c.Projections {
				cuts = append(cuts, identity.PrivacyExportContributorCutV1{ContributorID: projection.ContributorID, ProjectionID: projection.ProjectionID, CheckpointPosition: math.MaxUint64 - uint64(i)})
			}
			return a, cuts
		}
		cuts, err := capturePrivacyExportCuts(ctx, w, c)
		if err != nil {
			t.Fatal(err)
		}
		return a, cuts
	}
	seal := func(t *testing.T, c identity.PrivacyExportRequestCommand, a privacyAllocation, cuts []identity.PrivacyExportContributorCutV1, change func(*identity.PrivacyExportSnapshotSpecV1)) (identity.PrivacyExportSnapshotV1, identity.PrivacyExportEvidenceKey) {
		t.Helper()
		key, err := identity.NewPrivacyExportEvidenceKey(7, [32]byte{1})
		if err != nil {
			t.Fatal(err)
		}
		spec := identity.PrivacyExportSnapshotSpecV1{ExportID: a.exportID, TenantID: c.Binding.TenantID, SubjectID: c.Binding.UserID, CommandID: c.Binding.CommandID, IdentityVersion: a.identityVersion, PrivacyEpoch: a.privacyEpoch, LifecycleSequence: 9, RequestedAtMicroseconds: a.requestedAtMicroseconds, Cuts: cuts}
		if change != nil {
			change(&spec)
		}
		snapshot, err := key.SealSnapshotV1(spec)
		if err != nil {
			t.Fatal(err)
		}
		return snapshot, key
	}
	runScopedStagedExport := func(t *testing.T, afterReserve func(*testing.T, *PrivacyExportWorkerStore, PrivacyExportWorkerLease, PrivacyExportWorkerObjectReservation)) {
		reset()
		const email = "owner@example.test"
		const phone = "+15550001111"
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.user_profiles (tenant_id,user_id,name,image) VALUES
 ($1,$1,'Original Profile','https://profile.example.test/icon?fixture=excluded'),
 ('imported','01ARZ3NDEKTSV4RRFFQ69G5FAV','Other profile','')`, canonical); err != nil {
			t.Fatal("seed scoped profile rows", err)
		}
		t.Cleanup(func() {
			cleanup, done := context.WithTimeout(context.Background(), time.Second)
			defer done()
			if _, err := pool.Raw().Exec(cleanup, `DELETE FROM identity.user_profiles WHERE (tenant_id,user_id) IN
 (($1,$1),('imported','01ARZ3NDEKTSV4RRFFQ69G5FAV'))`, canonical); err != nil {
				t.Error("clean up fixture profiles", err)
			}
		})
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.identifiers
 (tenant_id,user_id,identifier_id,kind,canonical_value,display_value,verified,is_primary,version,verification_state,verification_version,verified_at)
 VALUES($1,$1,'email-fixture','email',$2,'',true,true,1,2,1,'2026-03-01 08:00:00+00'),
 ($1,$1,'phone-fixture','phone',$3,'',false,false,1,1,1,NULL),
 ($1,$1,'provider-fixture','provider-subject','provider-internal','',false,false,1,1,1,NULL),
 ('imported','01ARZ3NDEKTSV4RRFFQ69G5FAV','foreign-email','email','foreign@example.test','',false,false,1,1,1,NULL)`, canonical, email, phone); err != nil {
			t.Fatal("seed portable and unrelated real identifier partitions", err)
		}
		t.Cleanup(func() {
			cleanup, done := context.WithTimeout(context.Background(), time.Second)
			defer done()
			if _, err := pool.Raw().Exec(cleanup, `DELETE FROM identity.identifiers
 WHERE (tenant_id=$1 AND user_id=$1 AND identifier_id IN ('email-fixture','phone-fixture','provider-fixture'))
 OR (tenant_id='imported' AND user_id='01ARZ3NDEKTSV4RRFFQ69G5FAV' AND identifier_id='foreign-email')`, canonical); err != nil {
				t.Error("clean up fixture identifiers", err)
			}
		})
		seedPrivacyOAuthPortableAccountFixture(t, ctx, pool, canonical)
		c := request()
		if afterSeal != nil {
			c.ArtifactTTL = 15 * time.Minute
		}
		journalProbe := &privacyWorkerJournalProbe{}
		participants := []Contributor{&privacyAdmissionProbe{}}
		for i, projection := range c.Projections {
			switch projection.ContributorID {
			case "audit":
				c.Projections[i].ProjectionID = identity.PrivacyExportStagedSubjectV1
				participant, err := NewPrivacyExportPolicyEmptyContributor("audit")
				if err != nil {
					t.Fatal("configure the policy-empty audit projection", err)
				}
				participants = append(participants, participant)
			case "identity":
				c.Projections[i].ProjectionID = identity.PrivacyExportStagedSubjectV1
				participants = append(participants, NewIdentityPrivacyExportContributor())
			case "identity/email":
				c.Projections[i].ProjectionID = identity.PrivacyExportStagedSubjectV1
				participants = append(participants, NewEmailPrivacyExportContributor())
			case "identity/phone":
				c.Projections[i].ProjectionID = identity.PrivacyExportStagedSubjectV1
				participants = append(participants, NewPhonePrivacyExportContributor())
			case "identity/oauth":
				c.Projections[i].ProjectionID = identity.PrivacyExportStagedSubjectV1
				participants = append(participants, NewOAuthAccountPrivacyExportContributor())
			case "authorization":
				participants = append(participants, journalProbe)
			default:
				participants = append(participants, &privacyCutProbe{owner: projection.ContributorID, position: 1})
			}
		}
		registry, err := NewContributorRegistry(participants)
		if err != nil {
			t.Fatal(err)
		}
		c.Binding.CommandID, err = identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		command := recordPrivacy(t, func(original *identity.PrivacyExportRequestCommand) { *original = c }, nil, "portable-reader-fixture")
		c, _ = command.RequestPrivacyExport()
		w, tx := open(t, c)
		w.state.execution = &domainExecution{coordinator: &Coordinator{trackLifecyclePositions: true}}
		w.state.registry = registry.state
		commitJournal := preparePortableReaderJournal(t, ctx, tx, command)
		key, err := identity.NewPrivacyExportEvidenceKey(9, [32]byte{18})
		if err != nil {
			t.Fatal(err)
		}
		cipher, err := newPrivacyExportFragmentCipher("identifier-fixture", map[string][]byte{"identifier-fixture": bytes.Repeat([]byte{86}, 32)})
		if err != nil {
			t.Fatal(err)
		}
		receipt, err := stagePrivacyExportSnapshotWithFragments(ctx, w, c, key, cipher)
		if err != nil {
			t.Fatal("stage real identifier rows through original privacy Work", err)
		}
		commitJournal(receipt)
		if err := tx.Commit(ctx); err != nil {
			t.Fatal("commit real staged identifiers", err)
		}
		t.Cleanup(func() {
			cleanup, done := context.WithTimeout(context.Background(), time.Second)
			defer done()
			if _, err := pool.Raw().Exec(cleanup, `DELETE FROM identity.privacy_export_objects WHERE tenant_id=$1 AND user_id=$2 AND export_id=$3`,
				string(receipt.Snapshot.TenantID), string(receipt.Snapshot.SubjectID), string(receipt.Snapshot.ExportID)); err != nil {
				t.Error("clean up fixture object custody", err)
			}
			_, _ = pool.Raw().Exec(cleanup, `DELETE FROM identity.privacy_export_jobs WHERE export_id=$1`, string(receipt.Snapshot.ExportID))
		})
		// Change underlying fixture values without changing the user version to
		// prove the worker reopens the encrypted cut, not current tables. A
		// real profile write also advances the user version, denied below.
		later, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer later.Rollback(ctx)
		if _, err := later.Exec(ctx, `SELECT user_id FROM identity.users WHERE tenant_id=$1 AND user_id=$1 FOR UPDATE`, canonical); err != nil {
			t.Fatal("lock fixture subject before subsequent mutation", err)
		}
		if _, err := later.Exec(ctx, `UPDATE identity.identifiers SET canonical_value='new@example.test' WHERE tenant_id=$1 AND user_id=$1 AND identifier_id='email-fixture'`, canonical); err != nil {
			t.Fatal("change identifier after captured cut", err)
		}
		if _, err := later.Exec(ctx, `UPDATE identity.user_profiles SET name='Later Profile' WHERE tenant_id=$1 AND user_id=$1`, canonical); err != nil {
			t.Fatal("change profile after captured cut", err)
		}
		if _, err := later.Exec(ctx, `UPDATE identity.accounts SET linked=false
WHERE tenant_id=$1 AND user_id=$1 AND account_id='portable-oauth-owned'`, canonical); err != nil {
			t.Fatal("unlink OAuth account after captured cut", err)
		}
		if _, err := later.Exec(ctx, `UPDATE identity.lifecycle_positions SET position=position+1 WHERE tenant_id=$1 AND user_id=$1`, canonical); err != nil {
			t.Fatal("advance fixture frontier", err)
		}
		if err := later.Commit(ctx); err != nil {
			t.Fatal("commit fixture mutation", err)
		}
		store, err := NewPrivacyExportWorkerStore(pool, PrivacyExportWorkerStoreConfig{
			MaximumDuration: time.Second, LeaseDuration: 5 * time.Second, JobDuration: time.Minute,
			EvidenceKeys: []identity.PrivacyExportEvidenceKey{key},
		})
		if err != nil {
			t.Fatal(err)
		}
		job := PrivacyExportWorkerJobKey{TenantID: c.Binding.TenantID, UserID: c.Binding.UserID, ExportID: receipt.Snapshot.ExportID}
		wantStatus := identity.PrivacyExportStatusResult{ExportID: job.ExportID, Version: 1, Status: identity.PrivacyExportQueued, Contributors: []identity.ContributorReceipt{}, ErasureStatus: identity.PrivacyExportErasureNotRequired}
		checkNativePrivacyExportStatus(t, ctx, store, job, wantStatus)
		claim, err := NewPrivacyExportWorkerClaimID()
		if err != nil {
			t.Fatal(err)
		}
		lease, err := store.Claim(ctx, job, claim)
		if err != nil {
			t.Fatal("claim original durable staged job", err)
		}
		leased, _ := lease.Record()
		wantStatus.Status, wantStatus.Version = identity.PrivacyExportRunning, leased.Generation
		checkNativePrivacyExportStatus(t, ctx, store, job, wantStatus)
		provePrivacyWorkerJournal(t, ctx, store, lease, registry, journalProbe)
		reservation := provePrivacyObjectReservation(t, ctx, pool, store, lease)
		wantStatus.ObjectState = "staging"
		checkNativePrivacyExportStatus(t, ctx, store, job, wantStatus)
		if afterReserve != nil {
			afterReserve(t, store, lease, reservation)
			return
		}
		retainedKey := bytes.Repeat([]byte{86}, 32)
		reader, err := NewPrivacyExportWorkerFragmentReader(store, PrivacyExportWorkerFragmentReaderConfig{
			WrappingKeyReference: "rotated-fixture",
			WrappingKeys: map[string][]byte{
				"rotated-fixture":    bytes.Repeat([]byte{87}, 32),
				"identifier-fixture": retainedKey,
			},
		})
		if err != nil {
			t.Fatal("configure worker reader with retained admission key", err)
		}
		clear(retainedKey) // The configured worker owns its own copy of this key.
		fragments := make(map[string]identity.PrivacyExportFragmentV1)
		payloads := make(map[string][]byte)
		for owner, expected := range map[string]string{
			"identity":       `[{"id":"` + canonical + `","status":"active","name":"Original Profile"}]`,
			"identity/email": `[{"identifier_id":"email-fixture","kind":"email","value":"owner@example.test","verified":true,"primary":true,"verified_at":"2026-03-01T08:00:00Z"}]`,
			"identity/oauth": `[{"id":"portable-oauth-owned","provider":"oidc-portable"}]`,
			"identity/phone": `[{"identifier_id":"phone-fixture","kind":"phone","value":"+15550001111","verified":false,"primary":false}]`,
		} {
			var content bytes.Buffer
			fragment, err := reader.ReadStaged(ctx, lease, owner, c.MaximumBytes, &content)
			if err != nil || content.String() != expected || fragment.ContentDigest != sha256.Sum256([]byte(expected)) || fragment.ObservedCheckpoint.Position != 9 {
				t.Fatal("leased worker did not reopen the scoped original bytes", owner, err)
			}
			fragments[owner] = fragment
			payloads[owner] = content.Bytes()
		}
		var omitted bytes.Buffer
		fragment, err := reader.ReadStaged(ctx, lease, "audit", c.MaximumBytes, &omitted)
		if err != nil || fragment.Classification != identity.PrivacyExportFragmentNotApplicable ||
			fragment.ObservedCheckpoint.Position != 9 || fragment.ContentLength != 0 || fragment.ContentDigest != sha256.Sum256(nil) || omitted.Len() != 0 {
			t.Fatal("portable policy omission did not reopen as exact empty evidence at the original tracked cut", err)
		}
		fragments["audit"] = fragment
		manifest := provePortableFixtureArchive(t, ctx, key, receipt, lease, fragments, payloads)
		sealed, sealedManifest := provePrivacyObjectSeal(t, ctx, pool, store, lease, reservation, receipt, key, manifest)
		if afterSeal != nil {
			afterSeal(t, ctx, pool, store, lease, sealed, sealedManifest)
			return
		}
		assertDenied := func(selected PrivacyExportWorkerLease, owner string, remaining uint64) {
			t.Helper()
			var content bytes.Buffer
			if fragment, err := reader.ReadStaged(ctx, selected, owner, remaining, &content); err == nil || fragment != (identity.PrivacyExportFragmentV1{}) || content.Len() != 0 {
				t.Fatal("ineligible worker received fragment evidence or data", err)
			}
		}
		wrong := lease
		wrong.value.Generation++
		assertDenied(wrong, "identity/email", c.MaximumBytes)
		assertDenied(lease, "authorization", c.MaximumBytes) // Journal, never stage fallback.
		assertDenied(lease, "identity/email", 2)
		withoutRetainedKey, err := NewPrivacyExportWorkerFragmentReader(store, PrivacyExportWorkerFragmentReaderConfig{
			WrappingKeyReference: "rotated-fixture",
			WrappingKeys:         map[string][]byte{"rotated-fixture": bytes.Repeat([]byte{87}, 32)},
		})
		if err != nil {
			t.Fatal("configure worker reader without historical key", err)
		}
		var unavailable bytes.Buffer
		if fragment, err := withoutRetainedKey.ReadStaged(ctx, lease, "identity/email", c.MaximumBytes, &unavailable); err == nil || fragment != (identity.PrivacyExportFragmentV1{}) || unavailable.Len() != 0 {
			t.Fatal("reader exposed content without the retained admission key", err)
		}
		expired := lease
		if err := pool.Raw().QueryRow(ctx, `UPDATE identity.privacy_export_jobs SET worker_lease_until=requested_at+interval '1 microsecond'
 WHERE tenant_id=$1 AND user_id=$2 AND export_id=$3 RETURNING worker_lease_until`, string(job.TenantID), string(job.UserID), string(job.ExportID)).Scan(&expired.value.LeaseUntil); err != nil {
			t.Fatal("expire fixture custody", err)
		}
		assertDenied(expired, "identity/email", c.MaximumBytes)
		if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET version=4 WHERE tenant_id=$1 AND user_id=$1`, canonical); err != nil {
			t.Fatal("advance original identity fence", err)
		}
		if _, err := pool.Raw().Exec(ctx, `UPDATE identity.privacy_export_jobs SET worker_lease_until=$4
 WHERE tenant_id=$1 AND user_id=$2 AND export_id=$3`, string(job.TenantID), string(job.UserID), string(job.ExportID), lease.value.LeaseUntil); err != nil {
			t.Fatal("restore live fixture lease to isolate identity version", err)
		}
		assertDenied(lease, "identity", c.MaximumBytes)
		beforeJournal := journalProbe.reads
		var staleJournal bytes.Buffer
		if fragment, err := store.ReadJournal(ctx, lease, registry, "authorization", c.MaximumBytes, &staleJournal); err == nil || fragment != (identity.PrivacyExportFragmentV1{}) || staleJournal.Len() != 0 || journalProbe.reads != beforeJournal {
			t.Fatal("changed primary identity invoked a journal contributor or released fragment evidence", err)
		}
		if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET version=3 WHERE tenant_id=$1 AND user_id=$1`, canonical); err != nil {
			t.Fatal("restore fixture identity fence before publication", err)
		}
		provePrivacyObjectPublication(t, ctx, pool, store, lease, sealed, sealedManifest)
	}
	if afterSeal != nil {
		t.Run("original published archive expires", func(t *testing.T) {
			runScopedStagedExport(t, nil)
		})
		return
	}
	t.Run("actual staged identity and identifier rows preserve scoped original values", func(t *testing.T) {
		runScopedStagedExport(t, nil)
	})
	t.Run("committed unsealed cancellation retains original erasure custody", func(t *testing.T) {
		runScopedStagedExport(t, func(t *testing.T, store *PrivacyExportWorkerStore, _ PrivacyExportWorkerLease, reservation PrivacyExportWorkerObjectReservation) {
			proveCommittedUnsealedExportErasure(t, ctx, pool, store, reservation)
		})
	})
	t.Run("known worker failure atomically schedules the original reservation", func(t *testing.T) {
		runScopedStagedExport(t, func(t *testing.T, store *PrivacyExportWorkerStore, lease PrivacyExportWorkerLease, reservation PrivacyExportWorkerObjectReservation) {
			provePrivacyWorkerFinalizationFailure(t, ctx, pool, store, lease, reservation)
		})
	})
	t.Run("released hold schedules one successor for the original reservation", func(t *testing.T) {
		runScopedStagedExport(t, func(t *testing.T, store *PrivacyExportWorkerStore, lease PrivacyExportWorkerLease, reservation PrivacyExportWorkerObjectReservation) {
			provePrivacyExportHoldResume(t, ctx, pool, store, lease, reservation)
		})
	})
	t.Run("staged bytes keep original cut or roll back with admission", func(t *testing.T) {
		const captured = `{"name":"original-private-fixture"}`
		for _, mode := range []string{"terminal-denial", "aggregate-overflow", "wrong-cut", "false-absence", "commit"} {
			reset()
			c := request()
			for i := range c.Projections {
				c.Projections[i].ProjectionID = identity.PrivacyExportSubjectJournalV1
			}
			c.Projections[0].ProjectionID = identity.PrivacyExportStagedSubjectV1
			c.Projections[1].ProjectionID = identity.PrivacyExportStagedSubjectV1
			if mode == "aggregate-overflow" {
				c.MaximumBytes = 1 << 20
			}
			w, tx := open(t, c)
			// These test-only projections prove Work/ciphertext custody, not
			// the production owners' source completeness or redaction policy.
			if _, err := tx.Exec(ctx, `CREATE TEMP TABLE test_privacy_source(content text NOT NULL) ON COMMIT DROP`); err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(ctx, `INSERT INTO test_privacy_source(content) VALUES($1)`, captured); err != nil {
				t.Fatal(err)
			}
			checker := &privacyAdmissionProbe{}
			checker.inspect = func(_ context.Context, h PrivacyExportAdmissionWork) error {
				_, terminal, err := h.Command(checker)
				if err == nil && terminal && mode == "terminal-denial" {
					return identity.ForbiddenError{}
				}
				return err
			}
			contributors := []Contributor{checker}
			var overflowAttempts int
			for i, projection := range c.Projections {
				probe := &privacyCutProbe{owner: projection.ContributorID, position: uint64(i + 11)}
				if i < 2 {
					staged := &integrationPrivacyStagedProbe{privacyCutProbe: probe,
						absent: i == 1 && mode != "aggregate-overflow", wrongCut: i == 0 && mode == "wrong-cut", falseAbsence: i == 0 && mode == "false-absence"}
					if mode == "aggregate-overflow" {
						staged.overflowAttempts = &overflowAttempts
					}
					contributors = append(contributors, staged)
				} else {
					contributors = append(contributors, probe)
				}
			}
			registry, err := NewContributorRegistry(contributors)
			if err != nil {
				t.Fatal(err)
			}
			w.state.registry = registry.state
			key, err := identity.NewPrivacyExportEvidenceKey(7, [32]byte{1})
			if err != nil {
				t.Fatal(err)
			}
			cipher, err := newPrivacyExportFragmentCipher("fixture-v1", map[string][]byte{"fixture-v1": bytes.Repeat([]byte{189}, 32)})
			if err != nil {
				t.Fatal(err)
			}
			receipt, err := stagePrivacyExportSnapshotWithFragments(ctx, w, c, key, cipher)
			if mode != "commit" {
				if err == nil || receipt.Status != "" || w.usable() == nil || tx.Rollback(ctx) != nil {
					t.Fatalf("%s retained staged data or a live Work", mode)
				}
				if mode == "aggregate-overflow" && overflowAttempts != 2 {
					t.Fatal("shared limit did not reach both individually bounded owners")
				}
				var jobs, fragments int
				if err := pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM identity.privacy_export_jobs), (SELECT count(*) FROM identity.privacy_export_fragments)`).Scan(&jobs, &fragments); err != nil || jobs != 0 || fragments != 0 || readEpoch() != "1" {
					t.Fatalf("%s left an externally visible prefix: %v", mode, err)
				}
				continue
			}
			if err != nil || receipt.Status != identity.PrivacyExportQueued {
				t.Fatal("the original Work did not stage the mixed export", err)
			}
			if _, err := tx.Exec(ctx, `UPDATE test_privacy_source SET content='changed after capture'`); err != nil {
				t.Fatal(err)
			}
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				cleanup, done := context.WithTimeout(context.Background(), time.Second)
				defer done()
				_, _ = pool.Raw().Exec(cleanup, `DELETE FROM identity.privacy_export_jobs WHERE export_id=$1`, string(receipt.Snapshot.ExportID))
			})
			snapshot, err := key.VerifySnapshotV1(receipt.Snapshot)
			if err != nil || len(receipt.Snapshot.Contributors) != 23 {
				t.Fatal("the complete registered snapshot was not retained", err)
			}
			var plaintext bytes.Buffer
			fragment, err := readStagedPrivacyExportFragment(ctx, pool.Raw(), snapshot, c.Projections[0].ContributorID, cipher, c.MaximumBytes, &plaintext)
			if err != nil || plaintext.String() != captured || fragment.Classification != identity.PrivacyExportFragmentData || fragment.ContentDigest != sha256.Sum256([]byte(captured)) || fragment.ObservedCheckpoint.Position != 11 {
				t.Fatal("staged export did not reopen the exact original bytes", err)
			}
			plaintext.Reset()
			fragment, err = readStagedPrivacyExportFragment(ctx, pool.Raw(), snapshot, c.Projections[1].ContributorID, cipher, c.MaximumBytes, &plaintext)
			if err != nil || plaintext.Len() != 0 || fragment.Classification != identity.PrivacyExportFragmentNotApplicable || fragment.ContentDigest != sha256.Sum256(nil) || fragment.ObservedCheckpoint.Position != 12 {
				t.Fatal("staged export did not retain explicit absence", err)
			}
			var exposed bool
			if err := pool.Raw().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM identity.privacy_export_fragments WHERE position($1::bytea IN envelope)>0 OR position($2::bytea IN envelope)>0)`, []byte(captured[:len(captured)/2]), []byte(captured[len(captured)/2:])).Scan(&exposed); err != nil || exposed {
				t.Fatal("staged storage exposed plaintext", err)
			}
			if _, err := pool.Raw().Exec(ctx, `DELETE FROM identity.privacy_export_fragments WHERE export_id=$1 AND contributor_id=$2 AND ordinal=2`, string(receipt.Snapshot.ExportID), c.Projections[0].ContributorID); err != nil {
				t.Fatal(err)
			}
			plaintext.Reset()
			fragment, err = readStagedPrivacyExportFragment(ctx, pool.Raw(), snapshot, c.Projections[0].ContributorID, cipher, c.MaximumBytes, &plaintext)
			if err == nil || fragment != (identity.PrivacyExportFragmentV1{}) {
				t.Fatal("the interrupted stored fragment passed final validation")
			}
			if _, err := pool.Raw().Exec(ctx, `DELETE FROM identity.privacy_export_jobs WHERE export_id=$1`, string(receipt.Snapshot.ExportID)); err != nil {
				t.Fatal(err)
			}
		}
	})
	for _, variant := range []struct {
		name         string
		staged       bool
		denyTerminal bool
	}{
		{name: "original scope is sealed and rechecked"},
		{name: "staged projection cannot substitute a counter", staged: true},
		{name: "terminal denial rolls back epoch and snapshot", denyTerminal: true},
	} {
		t.Run(variant.name, func(t *testing.T) {
			reset()
			c := request()
			for i := range c.Projections {
				c.Projections[i].ProjectionID = identity.PrivacyExportSubjectJournalV1
			}
			if variant.staged {
				c.Projections[len(c.Projections)-1].ProjectionID = identity.PrivacyExportStagedSubjectV1
			}
			w, tx := open(t, c)
			auditScope, err := privacyExportAuditScope(c.Binding)
			if err != nil {
				t.Fatal(err)
			}
			plan := AuditPlan{EventType: privacyExportRequestAuditAction, SchemaVersion: 1, BindingDigest: auditScope,
				RetentionPolicyVersion: 1, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, Required: true}
			if err := bindAuditPlans(w, []AuditPlan{plan}); err != nil {
				t.Fatal("original request audit could not be frozen", err)
			}
			var terminalChecks int
			checker := &privacyAdmissionProbe{}
			checker.inspect = func(_ context.Context, h PrivacyExportAdmissionWork) error {
				got, terminal, err := h.Command(checker)
				if err != nil || got.Binding != c.Binding || got.SessionID != c.SessionID || got.SessionVersion != c.SessionVersion {
					t.Fatal("original admission scope changed", err)
				}
				if terminal {
					terminalChecks++
					if variant.denyTerminal {
						return identity.ForbiddenError{}
					}
				}
				return nil
			}
			contributors := []Contributor{checker}
			for i, projection := range c.Projections {
				contributors = append(contributors, &privacyCutProbe{owner: projection.ContributorID, position: uint64(i + 11)})
			}
			registry, err := NewContributorRegistry(contributors)
			if err != nil {
				t.Fatal(err)
			}
			w.state.registry = registry.state
			key, err := identity.NewPrivacyExportEvidenceKey(7, [32]byte{1})
			if err != nil {
				t.Fatal(err)
			}
			got, err := stagePrivacyExportSnapshot(ctx, w, c, key)
			if variant.staged || variant.denyTerminal {
				if err == nil || got.Status != "" || w.usable() == nil || (terminalChecks == 1) != variant.denyTerminal {
					t.Fatal("denied allocation escaped its Work", err)
				}
			} else {
				verified, verifyErr := key.VerifySnapshotV1(got.Snapshot)
				if err != nil || verifyErr != nil || !verified.Valid() || got.Status != identity.PrivacyExportQueued || got.Snapshot.LifecycleSequence != 9 || got.Snapshot.PrivacyEpoch != 2 || terminalChecks != 1 {
					t.Fatal("original native snapshot was not staged and rechecked", err, verifyErr)
				}
				for i, binding := range got.Snapshot.Contributors {
					if binding.ContributorID != c.Projections[i].ContributorID || binding.Checkpoint.Position != uint64(i+11) {
						t.Fatal("staged a different contributor cut")
					}
				}
				if err := stagePrivacyExportAudit(ctx, w); err != nil {
					t.Fatal("could not stage the allocated export audit", err)
				}
				audits, err := w.StagedAudits()
				if err != nil || len(audits) != 1 {
					t.Fatal("exact request audit missing", err)
				}
				record := audits[0].Record
				attrs := record.Attributes()
				if audits[0].Plan != plan || record.Subject().ID() != string(got.Snapshot.ExportID) || attrs["retention.class"] != "protected" || attrs["privacy.epoch"] != "2" || attrs["privacy.watermark_version"] != "1" {
					t.Fatal("audit did not retain the allocated subject and V1 watermark")
				}
				if digest, err := AuditBindingDigest(c.Binding, record); err != nil || digest != auditScope {
					t.Fatal("persistence could not recompute the original request audit scope", err)
				}
			}
			if err := tx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			var count int
			if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.privacy_export_jobs`).Scan(&count); err != nil || count != 0 || readEpoch() != "1" {
				t.Fatal("provisional snapshot or epoch escaped rollback", err)
			}
		})
	}
	t.Run("snapshot and epoch roll back together", func(t *testing.T) {
		reset()
		c := request()
		w, tx := open(t, c)
		a, cuts := allocateAndCapture(t, w, c, true)
		snapshot, key := seal(t, c, a, cuts, nil)
		receipt, err := persistPrivacyExportAllocation(ctx, w, c, snapshot, key)
		if err != nil || receipt.Status != identity.PrivacyExportQueued || receipt.Snapshot.PrivacyEpoch != 2 || receipt.Snapshot.LifecycleSequence != 9 {
			t.Fatal("snapshot not persisted", err)
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		var count int
		if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.privacy_export_jobs`).Scan(&count); err != nil || count != 0 || readEpoch() != "1" {
			t.Fatal("rollback left job or epoch", err)
		}
	})
	for _, name := range []string{"no allocation", "no capture", "wrong key", "changed command", "changed timestamp", "changed projection", "changed captured position", "changed lifecycle sequence", "changed intent", "duplicate", "changed identity", "changed authority", "changed epoch", "destruction after allocation"} {
		t.Run("storage denies "+name, func(t *testing.T) {
			reset()
			c := request()
			w, tx := open(t, c)
			a, cuts := allocateAndCapture(t, w, c, name != "no capture")
			change := func(spec *identity.PrivacyExportSnapshotSpecV1) {
				switch name {
				case "changed command":
					spec.CommandID = "AgICAgICAgICAgICAgICAg"
				case "changed timestamp":
					spec.RequestedAtMicroseconds++
				case "changed projection":
					spec.Cuts[0].ProjectionID = identity.PrivacyExportStagedSubjectV1
				case "changed captured position":
					spec.Cuts[0].CheckpointPosition--
				case "changed lifecycle sequence":
					spec.LifecycleSequence++
				}
			}
			snapshot, key := seal(t, c, a, cuts, change)
			if name == "no allocation" {
				w.state.privacyAllocation = nil
			}
			if name == "wrong key" {
				key, _ = identity.NewPrivacyExportEvidenceKey(7, [32]byte{2})
			}
			if name == "changed intent" {
				c.MaximumBytes++
			}
			changes := map[string]string{
				"changed identity":             "version=4",
				"changed authority":            "authority_version=5",
				"changed epoch":                "privacy_epoch=3",
				"destruction after allocation": "privacy_disposition='deletion-pending'",
			}
			if change := changes[name]; change != "" {
				if _, err := w.Exec(ctx, "UPDATE identity.users SET "+change+" WHERE tenant_id=$1", canonical); err != nil {
					t.Fatal(err)
				}
			}
			if name == "duplicate" {
				if _, err := persistPrivacyExportAllocation(ctx, w, c, snapshot, key); err != nil {
					t.Fatal(err)
				}
			}
			got, err := persistPrivacyExportAllocation(ctx, w, c, snapshot, key)
			if err == nil || got.Status != "" || w.usable() == nil {
				t.Fatal("invalid storage left usable Work")
			}
			if err := tx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			if readEpoch() != "1" {
				t.Fatal("failed storage advanced epoch")
			}
			var count int
			if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.privacy_export_jobs`).Scan(&count); err != nil || count != 0 {
				t.Fatal("failed storage left a queued row", err)
			}
		})
	}
	t.Run("unknown lifecycle frontier cannot allocate", func(t *testing.T) {
		reset()
		if _, err := pool.Raw().Exec(ctx, `DELETE FROM identity.lifecycle_positions WHERE tenant_id=$1 AND user_id=$1`, canonical); err != nil {
			t.Fatal(err)
		}
		c := request()
		w, tx := open(t, c)
		if got, err := allocatePrivacyExport(ctx, w, c); err == nil || got != (privacyAllocation{}) || w.usable() == nil {
			t.Fatal("an absent lifecycle sequence authorized an export allocation", err)
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		if readEpoch() != "1" {
			t.Fatal("a missing lifecycle sequence advanced the privacy epoch")
		}
	})
	t.Run("committed bytes reconstruct without changing snapshot", func(t *testing.T) {
		reset()
		c := request()
		w, tx := open(t, c)
		a, cuts := allocateAndCapture(t, w, c, true)
		snapshot, key := seal(t, c, a, cuts, nil)
		want, err := persistPrivacyExportAllocation(ctx, w, c, snapshot, key)
		if err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if _, err := pool.Raw().Exec(ctx, `DELETE FROM identity.privacy_export_jobs`); err != nil {
				t.Error(err)
			}
		}()
		var wire, digest []byte
		var storedEpoch, status string
		if err := pool.Raw().QueryRow(ctx, `SELECT receipt,snapshot_digest,privacy_epoch::text,status FROM identity.privacy_export_jobs WHERE tenant_id=$1 AND user_id=$1 AND export_id=$2`, canonical, string(a.exportID)).Scan(&wire, &digest, &storedEpoch, &status); err != nil {
			t.Fatal(err)
		}
		var got identity.PrivacyExportRequestReceipt
		if json.Unmarshal(wire, &got) != nil || got.Snapshot.Digest != want.Snapshot.Digest || string(digest) != string(want.Snapshot.Digest[:]) || storedEpoch != "2" || status != "queued" {
			t.Fatal("snapshot changed in storage")
		}
		verified, err := key.VerifySnapshotV1(got.Snapshot)
		if err != nil || !verified.Valid() || got.Snapshot.Contributors[0].Checkpoint.Position != math.MaxUint64 || got.Snapshot.EvidenceKeyVersion != 7 || readEpoch() != "2" {
			t.Fatal("stored snapshot cannot be reconstructed", err)
		}
		c.ExpectedPrivacyEpoch = 2
		w, tx = open(t, c)
		a, cuts = allocateAndCapture(t, w, c, true)
		snapshot, key = seal(t, c, a, cuts, nil)
		if got, err := persistPrivacyExportAllocation(ctx, w, c, snapshot, key); err == nil || got.Status != "" || w.usable() == nil {
			t.Fatal("command ID rebound to a second job")
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		if readEpoch() != "2" {
			t.Fatal("duplicate command advanced epoch")
		}
	})
	t.Run("active cursor failure poisons work after cursor closes", func(t *testing.T) {
		reset()
		c := request()
		w, tx := open(t, c)
		rows, err := w.Query(ctx, "SELECT 1")
		if err != nil {
			t.Fatal(err)
		}
		got, allocationErr := allocatePrivacyExport(ctx, w, c)
		rows.Close()
		if allocationErr == nil || got != (privacyAllocation{}) || w.usable() == nil {
			t.Fatal("ignored allocation failure left Work usable after cursor close")
		}
		if _, err := w.Exec(ctx, "SELECT 1"); err == nil {
			t.Fatal("failed Work accepted further execution")
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		if readEpoch() != "1" {
			t.Fatal("failed allocation changed privacy epoch")
		}
	})
	t.Run("rollback preserves original epoch", func(t *testing.T) {
		reset()
		c := request()
		w, tx := open(t, c)
		allocation, err := allocatePrivacyExport(ctx, w, c)
		if err != nil || allocation.privacyEpoch != 2 || allocation.identityVersion != 3 || allocation.authorityVersion != 4 || allocation.requestedAtMicroseconds <= 0 {
			t.Fatal("native allocation failed", err)
		}
		if _, err := identity.ParsePrivacyExportJobID(string(allocation.exportID)); err != nil {
			t.Fatal("invalid owner-generated export ID")
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		if readEpoch() != "1" {
			t.Fatal("rollback left an allocation prefix")
		}
	})
	for _, tc := range []struct {
		name, sql string
		change    func(*identity.PrivacyExportRequestCommand)
	}{
		{name: "blocked", sql: `UPDATE identity.users SET status='banned' WHERE tenant_id=$1`},
		{name: "pending anonymization", sql: `UPDATE identity.users SET privacy_disposition='anonymization-pending' WHERE tenant_id=$1`},
		{name: "pending deletion", sql: `UPDATE identity.users SET privacy_disposition='deletion-pending' WHERE tenant_id=$1`},
		{name: "stale user", change: func(c *identity.PrivacyExportRequestCommand) { c.ExpectedIdentityVersion = 2 }},
		{name: "future authority", change: func(c *identity.PrivacyExportRequestCommand) { c.ExpectedAuthorityVersion = 5 }},
		{name: "stale privacy", sql: `UPDATE identity.users SET privacy_epoch=2 WHERE tenant_id=$1`},
		{name: "foreign tenant", change: func(c *identity.PrivacyExportRequestCommand) { c.Binding.TenantID = "AgICAgICAgICAgICAgICAg" }},
		{name: "missing subject", sql: `DELETE FROM identity.users WHERE tenant_id=$1`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reset()
			c := request()
			if tc.change != nil {
				tc.change(&c)
			}
			if tc.name == "missing subject" {
				defer func() {
					if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version,authority_version) VALUES($1,$1,'active',3,4)`, canonical); err != nil {
						t.Fatal(err)
					}
				}()
			}
			if tc.sql != "" {
				if _, err := pool.Raw().Exec(ctx, tc.sql, canonical); err != nil {
					t.Fatal(err)
				}
			}
			w, tx := open(t, c)
			got, err := allocatePrivacyExport(ctx, w, c)
			if err == nil || got.exportID != "" || w.usable() == nil {
				t.Fatal("ineligible allocation succeeded or ignored failure remained usable")
			}
			if err := tx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
		})
	}
	t.Run("same fence has one durable winner", func(t *testing.T) {
		reset()
		c := request()
		var wg sync.WaitGroup
		results := make(chan error, 2)
		for range 2 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				tx, err := pool.Raw().Begin(ctx)
				if err != nil {
					results <- err
					return
				}
				defer tx.Rollback(ctx)
				bounded, stop := context.WithTimeout(ctx, 2*time.Second)
				w := Work{state: &workState{tx: tx, ctx: bounded, cancel: stop, binding: c.Binding, generation: 1}}
				defer invalidateWork(w)
				_, err = allocatePrivacyExport(ctx, w, c)
				if err == nil {
					err = tx.Commit(ctx)
				}
				results <- err
			}()
		}
		wg.Wait()
		close(results)
		wins, conflicts := 0, 0
		for err := range results {
			if err == nil {
				wins++
			} else {
				var conflict identity.ConflictError
				if errors.As(err, &conflict) {
					conflicts++
				} else {
					t.Fatal("unexpected allocation race failure", err)
				}
			}
		}
		if wins != 1 || conflicts != 1 || readEpoch() != "2" {
			t.Fatal("allocation fence was not single-winner")
		}
	})
	t.Run("full width counters and terminal overflow", func(t *testing.T) {
		reset()
		max := strconv.FormatUint(math.MaxUint64, 10)
		before := strconv.FormatUint(math.MaxUint64-1, 10)
		if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET version=$2::text::numeric,authority_version=$2::text::numeric,privacy_epoch=$3::text::numeric WHERE tenant_id=$1`, canonical, max, before); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Raw().Exec(ctx, `UPDATE identity.lifecycle_positions SET position=$2::text::numeric WHERE tenant_id=$1 AND user_id=$1`, canonical, max); err != nil {
			t.Fatal(err)
		}
		c := request()
		c.ExpectedIdentityVersion = math.MaxUint64
		c.ExpectedAuthorityVersion = math.MaxUint64
		c.ExpectedPrivacyEpoch = math.MaxUint64 - 1
		w, tx := open(t, c)
		got, err := allocatePrivacyExport(ctx, w, c)
		if err != nil || got.privacyEpoch != math.MaxUint64 || got.identityVersion != math.MaxUint64 || got.authorityVersion != math.MaxUint64 || got.lifecycleSequence != math.MaxUint64 {
			t.Fatal("full-width counters narrowed", err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		c.ExpectedPrivacyEpoch = math.MaxUint64
		w, tx = open(t, c)
		got, err = allocatePrivacyExport(ctx, w, c)
		if err == nil || got.exportID != "" || w.usable() == nil {
			t.Fatal("terminal privacy epoch wrapped")
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		if readEpoch() != max {
			t.Fatal("overflow changed terminal authority")
		}
	})
	t.Run("lifecycle writer lock cannot be bypassed", func(t *testing.T) {
		reset()
		writer, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer writer.Rollback(ctx)
		if _, err := writer.Exec(ctx, `UPDATE identity.users SET privacy_disposition='deletion-pending' WHERE tenant_id=$1`, canonical); err != nil {
			t.Fatal(err)
		}
		c := request()
		w, tx := open(t, c)
		short, stop := context.WithTimeout(ctx, 20*time.Millisecond)
		defer stop()
		got, err := allocatePrivacyExport(short, w, c)
		var deadline identity.DeadlineExceededError
		if !errors.As(err, &deadline) || got.exportID != "" || w.usable() == nil {
			t.Fatal("allocation bypassed lifecycle lock")
		}
		// pgx may close the connection on a query deadline. A closed connection
		// cannot retain a transaction; do not mistake that cleanup for a live tx.
		if err := tx.Rollback(ctx); err != nil && !tx.Conn().IsClosed() {
			t.Fatal(err)
		}
		if err := writer.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		w, tx = open(t, c)
		got, err = allocatePrivacyExport(ctx, w, c)
		var denied identity.ForbiddenError
		if !errors.As(err, &denied) || got.exportID != "" {
			t.Fatal("pending destruction lost after lock", err)
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		if readEpoch() != "1" {
			t.Fatal("denial advanced privacy authority")
		}
	})
	t.Run("domain constraints reject invalid persisted state", func(t *testing.T) {
		reset()
		for _, sql := range []string{`UPDATE identity.users SET privacy_epoch=0 WHERE tenant_id=$1`, `UPDATE identity.users SET privacy_epoch=1.5 WHERE tenant_id=$1`, `UPDATE identity.users SET privacy_epoch=18446744073709551616 WHERE tenant_id=$1`, `UPDATE identity.users SET privacy_disposition='unknown' WHERE tenant_id=$1`} {
			if _, err := pool.Raw().Exec(ctx, sql, canonical); err == nil {
				t.Fatal("invalid privacy authority persisted")
			}
		}
		if readEpoch() != "1" {
			t.Fatal("failed constraint left a prefix")
		}
	})
}
