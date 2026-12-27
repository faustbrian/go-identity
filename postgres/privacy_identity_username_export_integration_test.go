//go:build integration

package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5/stdlib"
)

// This component uses the real predeclared-user registration writer, username
// rename writer and terminal lifecycle-position writer. SQL audit/material
// participants and privacy admission/other-owner absence probes are test seams,
// not proof of password/session authorization or whole-export activation.
func TestPrivacyIdentityUsernameExportNativeRegisteredRenamedAndEncrypted(t *testing.T) {
	ctx, pool := lifecyclePositionDatabase(t)
	privacyUsernameExportInstall(t, ctx, pool)
	repo, err := NewRepository(pool, Config{MaximumDuration: 2 * time.Second, AttributeSchemas: []identity.AttributeSchema{storageSchema()}})
	if err != nil {
		t.Fatal(err)
	}
	binding := privacyUsernameExportRegister(t, ctx, pool, repo)
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.user_profiles(tenant_id,user_id,name,image) VALUES($1,$2,'Canonical Profile','https://profile.example.test/icon?excluded=yes')`, string(binding.TenantID), string(binding.UserID)); err != nil {
		t.Fatal("seed canonical optional profile", err)
	}
	privacyUsernameExportRename(t, ctx, pool, repo, binding, "successor", "Successor")
	var position string
	if err := pool.Raw().QueryRow(ctx, privacyIdentifierFrontierSQL, string(binding.TenantID), string(binding.UserID)).Scan(&position); err != nil || position != "2" {
		t.Fatal("native registration and rename did not advance actual subject position", err)
	}
	var retirements int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.identifier_retirements WHERE tenant_id=$1 AND user_id=$2`, string(binding.TenantID), string(binding.UserID)).Scan(&retirements); err != nil || retirements != 1 {
		t.Fatal("real rename did not retire predecessor", err)
	}

	p := NewIdentityWithUsernamePrivacyExportContributor()
	admission := &privacyAdmissionProbe{}
	w, request := privacyAdmissionFixture(t, admission)
	request.ExpectedIdentityVersion, request.ExpectedAuthorityVersion = 2, 1
	request.Binding.CommandID, err = identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	w.state.binding = request.Binding
	participants := []Contributor{admission}
	for _, owner := range identity.PrivacyExportContributorsV1() {
		if owner == "identity" {
			participants = append(participants, p)
		} else {
			participants = append(participants, &integrationPrivacyStagedProbe{privacyCutProbe: &privacyCutProbe{owner: owner, position: 1}, absent: true})
		}
	}
	registry, err := NewContributorRegistry(participants)
	if err != nil {
		t.Fatal(err)
	}
	w.state.registry = registry.state
	w.state.execution = &domainExecution{coordinator: &Coordinator{trackLifecyclePositions: true}}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	w.state.tx = tx
	key, err := identity.NewPrivacyExportEvidenceKey(1, [32]byte{18})
	if err != nil {
		t.Fatal(err)
	}
	cipher, err := newPrivacyExportFragmentCipher("username-fixture", map[string][]byte{"username-fixture": bytes.Repeat([]byte{86}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := stagePrivacyExportSnapshotWithFragments(ctx, w, request, key, cipher)
	if err != nil {
		t.Fatal("capture native combined projection in original locked Work", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal("commit same-Work encrypted fragments and parent job", err)
	}
	invalidateWork(w)
	snapshot, err := key.VerifySnapshotV1(receipt.Snapshot)
	if err != nil {
		t.Fatal(err)
	}
	record := snapshot.Record()
	spec := identity.PrivacyExportPortableSpecV1{Snapshot: snapshot, MaximumBytes: request.MaximumBytes}
	var readers []io.Reader
	var original []byte
	for _, owner := range record.Contributors {
		var wire []byte
		if err := pool.Raw().QueryRow(ctx, `SELECT envelope FROM identity.privacy_export_fragments WHERE tenant_id=$1 AND user_id=$2 AND export_id=$3 AND contributor_id=$4 AND ordinal=0`, string(record.TenantID), string(record.SubjectID), string(record.ExportID), owner.ContributorID).Scan(&wire); err != nil {
			t.Fatal("read committed encrypted header", err)
		}
		plain, err := cipher.open(ctx, record.Digest, owner.ContributorID, 0, wire)
		if err != nil {
			t.Fatal(err)
		}
		header, ok := decodePrivacyFragmentHeader(plain, request.MaximumBytes)
		if !ok {
			t.Fatal("invalid retained header")
		}
		spec.Fragments = append(spec.Fragments, privacyWorkerFragmentMetadata(record, owner, header))
		if owner.ContributorID != "identity" {
			readers = append(readers, nil)
			continue
		}
		if owner.Checkpoint.Position != 2 || header.Chunks != 1 {
			t.Fatal("combined projection did not bind native cut and one complete staged array")
		}
		if err := pool.Raw().QueryRow(ctx, `SELECT envelope FROM identity.privacy_export_fragments WHERE tenant_id=$1 AND user_id=$2 AND export_id=$3 AND contributor_id='identity' AND ordinal=1`, string(record.TenantID), string(record.SubjectID), string(record.ExportID)).Scan(&wire); err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(wire, []byte("Successor")) || bytes.Contains(wire, []byte("Canonical Profile")) {
			t.Fatal("same-Work storage retained plaintext")
		}
		original, err = cipher.open(ctx, record.Digest, "identity", 1, wire)
		if err != nil || snapshot.ValidateFragment(spec.Fragments[len(spec.Fragments)-1], original, request.MaximumBytes) != nil {
			t.Fatal("stored fragment lost exact authenticated content", err)
		}
		readers = append(readers, bytes.NewReader(original))
	}
	want := `[{"id":"AQEBAQEBAQEBAQEBAQEBAQ","status":"active","name":"Canonical Profile"},{"identifier_id":"native-username","kind":"username","value":"Successor","verified":false,"primary":false}]`
	if string(original) != want {
		t.Fatal("native combined fragment changed exact V1 values or included contact/retired data")
	}
	var archive bytes.Buffer
	result, err := identity.WritePrivacyExportPortableFragmentsV1(ctx, &archive, spec, readers)
	if err != nil || result.Digest != sha256.Sum256(archive.Bytes()) || strings.Count(archive.String(), `"value":"Successor"`) != 1 {
		t.Fatal("public V1 fragment renderer lost or duplicated native username", err)
	}
	for _, excluded := range []string{"Predecessor", "predecessor", "native@example.test", "excluded=yes", "normalization", "credential"} {
		if strings.Contains(archive.String(), excluded) {
			t.Fatal("portable archive exposed excluded or retired content")
		}
	}

	privacyUsernameExportTrackedUpdate(t, ctx, pool, repo, binding)
	for _, mode := range []string{"stale cut", "missing tracking", "foreign tenant", "missing subject", "unbound username", "future verification", "over-cap partition"} {
		t.Run(mode, func(t *testing.T) {
			live, access := privacyIdentityCutFixture(t)
			access.state.participant = p
			transaction, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer transaction.Rollback(context.Background())
			live.state.tx = transaction
			if _, err := transaction.Exec(ctx, `SELECT user_id FROM identity.users WHERE tenant_id=$1 AND user_id=$2 FOR UPDATE`, string(binding.TenantID), string(binding.UserID)); err != nil {
				t.Fatal(err)
			}
			checkpoint := uint64(3)
			switch mode {
			case "stale cut":
				checkpoint = 2
			case "missing tracking":
				if _, err := transaction.Exec(ctx, `DELETE FROM identity.lifecycle_positions WHERE tenant_id=$1 AND user_id=$2`, string(binding.TenantID), string(binding.UserID)); err != nil {
					t.Fatal(err)
				}
			case "foreign tenant", "missing subject":
				if mode == "foreign tenant" {
					live.state.binding.TenantID = "foreign-tenant"
				} else {
					live.state.binding.UserID = "missing-user"
				}
				live.state.privacyAdmission.command.Binding = live.state.binding
			case "over-cap partition":
				if _, err := transaction.Exec(ctx, `INSERT INTO identity.identifiers(tenant_id,user_id,identifier_id,kind,canonical_value,version,verification_state,verification_version)
 SELECT $1,$2,'extra-'||n::text,'email','extra-'||n::text||'@example.test',1,1,1 FROM generate_series(1,128) n`, string(binding.TenantID), string(binding.UserID)); err != nil {
					t.Fatal(err)
				}
			case "unbound username":
				if _, err := transaction.Exec(ctx, `UPDATE identity.identifiers SET normalization_profile='',normalization_version=0 WHERE tenant_id=$1 AND user_id=$2 AND kind='username'`, string(binding.TenantID), string(binding.UserID)); err != nil {
					t.Fatal(err)
				}
			case "future verification":
				if _, err := transaction.Exec(ctx, `UPDATE identity.identifiers SET verified=true,verification_state=2,verified_at=clock_timestamp()+interval '1 day' WHERE tenant_id=$1 AND user_id=$2 AND kind='username'`, string(binding.TenantID), string(binding.UserID)); err != nil {
					t.Fatal(err)
				}
			}
			fragment := PrivacyExportFragmentWork{state: &privacyFragmentInvocation{access: access, participant: p, binding: identity.PrivacyExportContributorBindingV1{ContributorID: "identity", ContractMajor: 1, ProjectionID: identity.PrivacyExportStagedSubjectV1, Checkpoint: identity.PrivacyExportCheckpointV1{Major: 1, Position: checkpoint}}}}
			got, err := p.CapturePrivacyExportFragment(live.state.ctx, fragment)
			if _, unavailable := errors.AsType[identity.UnavailableError](err); !unavailable || got != (PrivacyExportFragmentCapture{}) || fragment.state.chunks != 0 {
				t.Fatal("stale, unavailable or over-cap state became data or successful absence", err)
			}
		})
	}
}

func privacyUsernameExportInstall(t *testing.T, ctx context.Context, pool *database.Pool) {
	t.Helper()
	var source migrations.Source = StatusMigrationSource{Base: MigrationSource{}, Version: 10}
	source = IdentifierMutationMigrationSource{Base: source, Version: 11}
	source = CredentialMigrationSource{Base: source, Version: 12}
	source = PasswordRegistrationMigrationSource{Base: source, Version: 13}
	source = PasswordSignupAcceptanceMigrationSource{Base: source, Version: 14}
	source = IdentifierNormalizationMigrationSource{Base: source, Version: 15}
	source = EmailVerificationMigrationSource{Base: source, Version: 16}
	source = UsernameRegistrationMigrationSource{Base: source, Version: 17}
	source = LifecyclePositionMigrationSource{Base: source, Version: 18}
	source = PrivacyExportMigrationSource{Base: source, Version: 19}
	source = PrivacyExportJobMigrationSource{Base: source, Version: 20}
	source = PrivacyExportFragmentMigrationSource{Base: source, Version: 21}
	db := stdlib.OpenDBFromPool(pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(source, backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("install real native migration history", err)
	}
	if _, err := pool.Raw().Exec(ctx, `CREATE TABLE public.identity_test_audits(event_id text PRIMARY KEY,command_id text NOT NULL UNIQUE);
 CREATE TABLE public.identity_test_lifecycle(event_id text PRIMARY KEY,command_id text NOT NULL UNIQUE);
 CREATE TABLE public.identity_test_registration_material(command_id text PRIMARY KEY,user_id text NOT NULL)`); err != nil {
		t.Fatal(err)
	}
}

func privacyUsernameExportRegister(t *testing.T, ctx context.Context, pool *database.Pool, repo *Repository) identity.CommandBinding {
	t.Helper()
	const canonical = "AQEBAQEBAQEBAQEBAQEBAQ"
	binding := codecBinding()
	binding.TenantID, binding.UserID, binding.ActorID = canonical, canonical, canonical
	commandID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	binding.CommandID = commandID
	intent := PasswordRegistrationIntent{
		Creation:          identity.CreateUserCommand{Binding: binding, Status: identity.StatusActive, Attributes: storageValues()},
		Identifier:        identity.Identifier{ID: "native-email", UserID: binding.UserID, Kind: identity.IdentifierEmail, CanonicalValue: "native@example.test", Version: 1},
		Username:          identity.Identifier{ID: "native-username", UserID: binding.UserID, Kind: identity.IdentifierUsername, CanonicalValue: "predecessor", DisplayValue: "Predecessor", Version: 1, NormalizationProfile: "identity.username.latin-v1", NormalizationVersion: 1},
		Credential:        identity.CredentialRef{ID: "native-password", TenantID: binding.TenantID, UserID: binding.UserID, Kind: identity.CredentialPassword, Owner: "identity/password", Version: 1},
		ComparisonProfile: "email-v1",
	}
	fields, err := PasswordRegistrationFields(intent)
	if err != nil {
		t.Fatal("freeze native registration fields", err)
	}
	op := identity.FeatureOperation{Owner: "identity/username", OperationID: "identity.username.signup", SchemaID: "username-signup", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordOmitted}
	binding.OperationID, binding.SchemaID = op.OperationID, op.SchemaID
	command, err := identity.NewFeaturePasswordSignupCommand(identity.FeatureCommandSpec{Binding: binding, Operation: op, Fields: fields}, "$synthetic$prepared-registration-verifier", auth.NewBearerCredential(base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))))
	if err != nil {
		t.Fatal("construct native registration command", err)
	}
	domain, err := NewPasswordRegistrationDomain(repo, PasswordRegistrationDomainConfig{ComparisonProfile: "email-v1", CurrentIdentifierKeyVersion: 1, RetainedIdentifierKeys: map[uint32][32]byte{1: {1}}})
	if err != nil {
		t.Fatal("construct native registration domain", err)
	}
	phase := &registrationTestPhase{domain: domain, expected: command, intent: intent}
	registry, err := NewContributorRegistry([]Contributor{repo, &recoveryAuditPhase{}, &recoveryLifecyclePhase{}, phase})
	if err != nil {
		t.Fatal("register native registration contributors", err)
	}
	coordinator, err := NewCoordinator(pool, registry, CoordinatorConfig{IssuanceWithoutPrivacy: true, MaximumDuration: 2 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}, TrackLifecyclePositions: true})
	if err != nil {
		t.Fatal("construct tracked registration coordinator", err)
	}
	_, _, plan := featurePlanFixture(t)
	plan.Contributors, plan.SubjectType = registry.Descriptors(), "user"
	plan.Feature = &FeatureRegistration{Contributor: phase.Descriptor(), Operation: op}
	plan.Lifecycle = &LifecyclePlan{EventType: "user.created.v1"}
	plan.Audits[0].EventType, plan.Audits[0].RetentionClass = op.OperationID, "protected"
	seed, err := securityMutationAudit(ctx, binding, 0, 0, time.Now().UTC().Truncate(time.Microsecond), "committed", op.OperationID, "user", string(binding.UserID), "protected", true)
	if err != nil {
		t.Fatal("construct original registration audit", err)
	}
	plan.Audits[0].BindingDigest, err = FeatureAuditBindingDigest(binding, op, "user", seed)
	if err != nil {
		t.Fatal("bind original registration audit", err)
	}
	plan, err = coordinator.PrepareCommandPlan(binding, command, plan)
	if err != nil {
		t.Fatal("prepare real username registration", err)
	}
	reservation, _, err := coordinator.ReserveCommand(ctx, binding, command, plan)
	if err != nil {
		t.Fatal("reserve native registration", err)
	}
	w, err := coordinator.Begin(ctx, reservation)
	if err != nil {
		t.Fatal("begin native registration Work", err)
	}
	result, err := coordinator.ApplyFeature(ctx, w, command)
	if err != nil {
		_, _ = coordinator.Abort(w, err)
		t.Fatal("apply real username registration", err)
	}
	result, err = coordinator.Commit(w, result)
	if err != nil || result.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("commit real username registration", err)
	}
	return binding
}

func privacyUsernameExportRename(t *testing.T, ctx context.Context, pool *database.Pool, repo *Repository, binding identity.CommandBinding, canonical, display string) {
	t.Helper()
	state, err := repo.GetIdentifierState(ctx, identity.IdentifierQuery{TenantID: binding.TenantID, UserID: binding.UserID, MaximumIdentifiers: 128})
	if err != nil {
		t.Fatal("read native registered username", err)
	}
	var current identity.Identifier
	var verification identity.Verification
	for i, row := range state.Identifiers {
		if row.Kind == identity.IdentifierUsername {
			current, verification = row, state.Verifications[i]
		}
	}
	domain, err := NewUsernameRenameDomain(repo, UsernameRenameDomainConfig{NormalizationProfile: current.NormalizationProfile, NormalizationVersion: current.NormalizationVersion, CurrentIdentifierKeyVersion: 1, RetainedIdentifierKeys: map[uint32][32]byte{1: {1}}, ReuseCooldown: 24 * time.Hour})
	if err != nil {
		t.Fatal("construct native rename domain", err)
	}
	intent := UsernameRenameIntent{Change: identity.IdentifierChange{TenantID: binding.TenantID, UserID: binding.UserID, ID: current.ID, Action: identity.IdentifierRename, Kind: identity.IdentifierUsername, CanonicalValue: canonical, DisplayValue: display, NormalizationProfile: current.NormalizationProfile, NormalizationVersion: current.NormalizationVersion, ExpectedUserVersion: state.User.Version, ExpectedAuthorityVersion: state.AuthorityVersion, ExpectedIdentifierVersion: current.Version, ExpectedVerificationVersion: verification.Version}}
	fields, err := UsernameRenameFields(intent)
	if err != nil {
		t.Fatal("freeze native rename intent", err)
	}
	op := usernameRenameOperation()
	binding.CommandID, err = identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	binding.RecordID, binding.OperationID, binding.SchemaID = string(current.ID), op.OperationID, op.SchemaID
	command, err := identity.NewFeatureSessionCommand(identity.FeatureCommandSpec{Binding: binding, Operation: op, Fields: fields}, auth.NewBearerCredential(base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{8}, 32))))
	if err != nil {
		t.Fatal("construct native rename command", err)
	}
	phase := usernameRenameMapperFixture{intent: intent, domain: domain}
	feature := &FeatureRegistration{Contributor: ContributorDescriptor{Owner: "identity/username/postgres", ContractID: "identity.username", Version: 1}, Operation: op}
	_, _, auditPlan := auditFixture(t)
	auditPlan.EventType, auditPlan.RetentionClass = op.OperationID, "protected"
	seed, err := securityMutationAudit(ctx, binding, current.Version, current.Version+1, time.Now().UTC().Truncate(time.Microsecond), "committed", op.OperationID, "identifier", binding.RecordID, "protected", true)
	if err != nil {
		t.Fatal("construct original rename audit", err)
	}
	auditPlan.BindingDigest, err = FeatureAuditBindingDigest(binding, op, "identifier", seed)
	if err != nil {
		t.Fatal("bind original rename audit", err)
	}
	plan := &admittedKernelPlan{binding: binding, feature: feature, subjectType: "identifier", lifecycle: &LifecyclePlan{EventType: "identifier.updated.v1", BeforeVersion: current.Version, AfterVersion: current.Version + 1}, audits: []AuditPlan{auditPlan}, contributors: []registeredContributor{{descriptor: repo.Descriptor(), contributor: repo}, {descriptor: feature.Contributor, contributor: phase}}}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	bounded, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	w := Work{state: &workState{ctx: bounded, cancel: cancel, tx: tx, binding: binding, generation: 1, feature: feature, subjectType: "identifier", lifecycle: &workLifecycle{plan: *plan.lifecycle}, execution: &domainExecution{reservation: &reservationState{plan: plan}}}}
	defer invalidateWork(w)
	if err := bindAuditPlans(w, plan.audits); err != nil {
		t.Fatal("declare native rename audit before SQL", err)
	}
	if err := prepareUsernameRename(bounded, w, command); err != nil {
		t.Fatal("prepare native rename", err)
	}
	if err := applyUsernameRename(bounded, w); err != nil {
		t.Fatal("apply native rename", err)
	}
	now, err := w.DatabaseTime(bounded)
	if err != nil {
		t.Fatal(err)
	}
	record, err := securityMutationAudit(ctx, binding, current.Version, current.Version+1, now, "committed", op.OperationID, "identifier", binding.RecordID, "protected", true)
	if err != nil {
		t.Fatal("build native rename audit", err)
	}
	if err := w.StageAudit(0, record); err != nil {
		t.Fatal("stage native rename audit", err)
	}
	if err := (&domainAuditPhase{}).PersistAudits(bounded, w); err != nil {
		t.Fatal("persist native rename audit", err)
	}
	if err := w.StageLifecycle(0, now); err != nil {
		t.Fatal("stage native rename lifecycle", err)
	}
	if err := (&domainLifecyclePhase{}).PersistLifecycle(bounded, w); err != nil {
		t.Fatal("persist native rename lifecycle", err)
	}
	if err := advanceStagedLifecyclePositions(w, nil, false); err != nil {
		t.Fatal("advance original rename's actual lifecycle position", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

func privacyUsernameExportTrackedUpdate(t *testing.T, ctx context.Context, pool *database.Pool, repo *Repository, binding identity.CommandBinding) {
	t.Helper()
	registry, err := NewContributorRegistry([]Contributor{repo, &recoveryAuditPhase{}, &recoveryLifecyclePhase{}})
	if err != nil {
		t.Fatal(err)
	}
	coordinator, err := NewCoordinator(pool, registry, CoordinatorConfig{IssuanceWithoutPrivacy: true, MaximumDuration: 2 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}, TrackLifecyclePositions: true})
	if err != nil {
		t.Fatal(err)
	}
	owner, err := NewUserUpdateUnitOfWork(coordinator, repo, CreationUnitOfWorkConfig{RetentionPolicyVersion: 1})
	if err != nil {
		t.Fatal(err)
	}
	binding.CommandID, err = identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	binding.OperationID, binding.SchemaID = "identity.user.update-admin", "fields"
	value := storageValues()[1]
	value.Value.Scalar.Bool = true
	command, err := identity.NewUserUpdateCommand(identity.UpdateUserCommand{Binding: binding, ExpectedVersion: 2, Attributes: []identity.AttributeUpdate{value}})
	if err != nil {
		t.Fatal(err)
	}
	result, err := owner.Execute(ctx, command)
	if err != nil || result.Outcome != identity.CommitOutcomeCommitted || result.User.Version != 3 {
		t.Fatal("later actual tracked user mutation did not commit", err)
	}
}
