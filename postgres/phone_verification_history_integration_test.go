//go:build integration

package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestPhoneVerificationHistoryNativeCreationCohortAndReplay(t *testing.T) {
	ctx, pool := lifecyclePositionDatabase(t)
	source := PhoneVerificationHistoryMigrationSource{Base: LifecyclePositionMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11}
	history, err := source.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, migration := range history {
		if _, err := pool.Raw().Exec(ctx, migration.UpSQL()); err != nil {
			t.Fatal("install actual native phone history", err)
		}
	}
	if _, err := pool.Raw().Exec(ctx, `CREATE TABLE public.identity_test_audits(event_id text PRIMARY KEY,command_id text NOT NULL UNIQUE); CREATE TABLE public.identity_test_lifecycle(event_id text PRIMARY KEY,command_id text NOT NULL UNIQUE)`); err != nil {
		t.Fatal(err)
	}
	repository, err := NewRepository(pool, Config{MaximumDuration: 2 * time.Second, AttributeSchemas: []identity.AttributeSchema{storageSchema()}})
	if err != nil {
		t.Fatal(err)
	}
	outbox := &lifecyclePositionRecorder{}
	registry, err := NewContributorRegistry([]Contributor{repository, &domainAuditPhase{}, outbox})
	if err != nil {
		t.Fatal(err)
	}
	owner := func(selected bool) *CreationUnitOfWork {
		t.Helper()
		coordinator, err := NewCoordinator(pool, registry, CoordinatorConfig{IssuanceWithoutPrivacy: true, MaximumDuration: 2 * time.Second, LeaseDuration: time.Minute,
			CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}, TrackLifecyclePositions: true, TrackPhoneVerificationHistory: selected})
		if err != nil {
			t.Fatal(err)
		}
		creation, err := NewCreationUnitOfWork(coordinator, repository, CreationUnitOfWorkConfig{RetentionPolicyVersion: 1})
		if err != nil {
			t.Fatal(err)
		}
		return creation
	}
	command := func(user identity.UserID) identity.Command {
		t.Helper()
		binding := codecBinding()
		binding.TenantID, binding.UserID = "phone-history-tenant", user
		binding.CommandID, err = identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		result, err := identity.NewUserCreationCommand(identity.CreateUserCommand{Binding: binding, Status: identity.StatusActive})
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	legacy, selected := owner(false), owner(true)
	old := command("legacy-phone-history-user")
	if result, err := legacy.Execute(ctx, old); err != nil || result.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("legacy creation", err)
	}
	if _, err := selected.Execute(ctx, old); err != nil {
		t.Fatal("replay legacy creation under selected runtime", err)
	}
	var count int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.phone_verification_tracking`).Scan(&count); err != nil || count != 0 {
		t.Fatal("old original command fabricated historical coverage", err)
	}
	current := command("selected-phone-history-user")
	receipt, err := selected.Execute(ctx, current)
	if err != nil || receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("selected actual native creation", err)
	}
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.phone_verification_tracking WHERE tenant_id=$1 AND user_id=$2 AND command_id=$3`, string(receipt.Binding.TenantID), string(receipt.Binding.UserID), string(receipt.Binding.CommandID)).Scan(&count); err != nil || count != 1 {
		t.Fatal("actual selected creation did not atomically start truthful phone history coverage", count, err)
	}
	if replay, err := selected.Execute(ctx, current); err != nil || replay != receipt {
		t.Fatal("selected creation replay changed its original receipt", err)
	}
	outbox.wrote, outbox.failAfterWrite = false, true
	if result, err := selected.Execute(ctx, command("rolled-back-phone-history-user")); err != nil || result.Validate() != nil || result.Outcome != identity.CommitOutcomeNotCommitted || !outbox.wrote {
		t.Fatal("outbox failure committed selected user creation")
	}
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.phone_verification_tracking`).Scan(&count); err != nil || count != 1 {
		t.Fatal("creation rollback/replay leaked or duplicated phone coverage", count, err)
	}
}

// These primary-query boundary cases borrow the established cut-invocation
// fixture, not a public authentication ceremony. Genuine signup/phone/OTP and
// staged worker custody are exercised independently by the Reference cases.
func TestPhoneVerificationHistoryCutRejectsUntrackedForeignAndStaleScope(t *testing.T) {
	ctx, pool := lifecyclePositionDatabase(t)
	history, err := (PhoneVerificationHistoryMigrationSource{Base: LifecyclePositionMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, migration := range history {
		if _, err := pool.Raw().Exec(ctx, migration.UpSQL()); err != nil {
			t.Fatal(err)
		}
	}
	const id = "AQEBAQEBAQEBAQEBAQEBAQ"
	for _, query := range []string{
		`INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES($1,$1,'active',1),('other-tenant',$1,'active',1)`,
		`INSERT INTO identity.lifecycle_positions(tenant_id,user_id,position) VALUES($1,$1,7)`,
		`INSERT INTO identity.phone_verification_tracking(tenant_id,user_id,command_id) VALUES('other-tenant',$1,$1)`,
	} {
		if _, err := pool.Raw().Exec(ctx, query, id); err != nil {
			t.Fatal("seed exact untracked subject and independent foreign marker", err)
		}
	}
	for _, mode := range []string{"untracked-foreign-marker", "stale-snapshot", "unknown-contract", "retained-invocation"} {
		t.Run(mode, func(t *testing.T) {
			w, _, _ := privacyCutFixture(t)
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(context.Background())
			if mode == "stale-snapshot" {
				if _, err := tx.Exec(ctx, `INSERT INTO identity.phone_verification_tracking(tenant_id,user_id,command_id) VALUES($1,$1,$1)`, id); err != nil {
					t.Fatal(err)
				}
			}
			w.state.tx = tx
			w.state.execution = &domainExecution{coordinator: &Coordinator{trackLifecyclePositions: true}}
			p := NewPhoneWithVerificationHistoryPrivacyExportContributor()
			capture := &privacyCutCaptureState{generation: w.state.generation, registry: w.state.registry, admission: w.state.privacyAdmission, active: true}
			w.state.privacyAllocation.cutCapture = capture
			access := PrivacyExportCutWork{state: &privacyCutInvocation{work: w, allocation: w.state.privacyAllocation, capture: capture, participant: p, active: mode != "retained-invocation", projection: identity.PrivacyExportProjectionSpecV1{ContributorID: "identity/phone", ProjectionID: identity.PrivacyExportStagedSubjectV1}}}
			if mode == "untracked-foreign-marker" {
				position, err := p.CapturePrivacyExportCut(w.state.ctx, access)
				var unavailable identity.UnavailableError
				if position != 0 || !errors.As(err, &unavailable) {
					t.Fatal("foreign cohort marker qualified an untracked original subject", err)
				}
				return
			}
			binding := identity.PrivacyExportContributorBindingV1{ContributorID: "identity/phone", ContractMajor: 1, ProjectionID: identity.PrivacyExportStagedSubjectV1, Checkpoint: identity.PrivacyExportCheckpointV1{Major: 1, Position: 6}}
			if mode == "unknown-contract" {
				binding.ContractMinor = 1
			}
			fragment := PrivacyExportFragmentWork{state: &privacyFragmentInvocation{access: access, participant: p, binding: binding}}
			out, err := p.CapturePrivacyExportFragment(w.state.ctx, fragment)
			if err == nil || out != (PrivacyExportFragmentCapture{}) {
				t.Fatal("stale snapshot, unsupported contract or retained Work disclosed phone history")
			}
			if mode == "stale-snapshot" {
				var conflict identity.ConflictError
				if !errors.As(err, &conflict) {
					t.Fatal("stale original cut did not retain its exact conflict", err)
				}
			}
		})
	}
}

func TestPhoneVerificationHistoryNumericOrderAndOverflow(t *testing.T) {
	ctx, pool := lifecyclePositionDatabase(t)
	history, err := (PhoneVerificationHistoryMigrationSource{Base: LifecyclePositionMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, migration := range history {
		if _, err := pool.Raw().Exec(ctx, migration.UpSQL()); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('tenant','numeric-history','active',1);
INSERT INTO identity.phone_verification_tracking(tenant_id,user_id,command_id) VALUES('tenant','numeric-history','AQEBAQEBAQEBAQEBAQEBAQ');
INSERT INTO identity.phone_verification_history(tenant_id,user_id,identifier_id,command_id,identifier_version,verification_version,state,removed,recorded_at,verified_at)
SELECT 'tenant','numeric-history','phone',rtrim(translate(encode(int8send(1)||int8send(v),'base64'),'+/','-_'),'='),v,CASE WHEN v=1 THEN 1 ELSE 2 END,CASE WHEN v=1 THEN 1 ELSE 2 END,false,timestamptz '2026-12-01 00:00:00+00'+v*interval '1 second',CASE WHEN v=1 THEN NULL ELSE timestamptz '2026-12-01 00:00:00+00' END FROM generate_series(1,12::bigint)v`); err != nil {
		t.Fatal("seed actual native schema with a retained twelve-version chain", err)
	}
	read := func(want int) {
		t.Helper()
		w, _, _ := privacyCutFixture(t)
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(context.Background())
		w.state.tx = tx
		rows, err := w.Query(w.state.ctx, phoneVerificationHistoryExportSQL, "tenant", "numeric-history", maximumPhoneVerificationHistoryExport+1)
		if err != nil {
			t.Fatal("execute exact history query with the closed Work binary profile", err)
		}
		retained, err := readPhoneVerificationHistory(rows)
		if want > maximumPhoneVerificationHistoryExport {
			var unavailable identity.UnavailableError
			if !errors.As(err, &unavailable) {
				t.Fatal("overflow returned a usable history prefix")
			}
			return
		}
		if err != nil || len(retained) != want {
			t.Fatal("retained numeric history read failed", len(retained), err)
		}
		for index, row := range retained {
			if row.IdentifierVersion != uint64(index+1) {
				t.Fatalf("numeric version %d moved to ordinal %d", row.IdentifierVersion, index+1)
			}
		}
		current := phoneHistoryIdentifier{ID: "phone", CanonicalValue: "+12025550123", Version: uint64(want), VerificationVersion: 2, State: identity.VerificationVerified, Verified: true, VerifiedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}
		content, err := encodePhoneHistoryExport([]phoneHistoryIdentifier{current}, retained)
		if err != nil || len(content) == 0 {
			t.Fatal("valid twelve-version native history was not portable", err)
		}
		var projection struct {
			History []struct {
				Version uint64 `json:"identifier_version"`
			} `json:"verification_history"`
		}
		if json.Unmarshal(content, &projection) != nil || len(projection.History) != want {
			t.Fatal("ordered native history was lost from the selected projection")
		}
		for index, row := range projection.History {
			if row.Version != uint64(index+1) {
				t.Fatal("selected projection reordered the retained numeric versions")
			}
		}
	}
	read(12)
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.phone_verification_history(tenant_id,user_id,identifier_id,command_id,identifier_version,verification_version,state,removed,recorded_at,verified_at)
SELECT 'tenant','numeric-history','phone',rtrim(translate(encode(int8send(1)||int8send(v),'base64'),'+/','-_'),'='),v,2,2,false,timestamptz '2026-12-01 00:00:00+00'+v*interval '1 second',timestamptz '2026-12-01 00:00:00+00' FROM generate_series(13,10000::bigint)v`); err != nil {
		t.Fatal("seed retained history overflow", err)
	}
	read(10000)
}
