//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5/pgconn"
)

// Device/continuation authentication and capability ownership are deliberate
// seams. The coordinator reservation, counter owner, typed bindings, PostgreSQL
// checks, windows, aliases, charges and snapshots are real. No session is issued.
type trustedDeviceCounterFeature struct {
	counterFeature
	child      kernel.CapabilityPlan
	completion kernel.MFACompletionPlan
}

func (*trustedDeviceCounterFeature) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}
}
func (*trustedDeviceCounterFeature) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{{Owner: "identity/mfa", OperationID: "identity.mfa.trusted-device-use", SchemaID: "mfa-trusted-device-use", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordOmitted, SubjectRequirement: identity.FeatureSubjectAnonymousFlow}}
}
func (f *trustedDeviceCounterFeature) ValidateMFACompletion(_ identity.Command, child kernel.CapabilityPlan, completion kernel.MFACompletionPlan) error {
	if child != f.child || completion != f.completion {
		return identity.ConflictError{}
	}
	return nil
}
func (*trustedDeviceCounterFeature) CheckFeatureCommit(context.Context, kernel.Work, identity.Command) error {
	return identity.UnavailableError{}
}
func (*trustedDeviceCounterFeature) ApplyFeature(context.Context, kernel.Work, identity.Command) (identity.FeatureReceipt, error) {
	return identity.FeatureReceipt{}, identity.UnavailableError{}
}

type trustedDeviceCounterCapability struct{ child kernel.CapabilityPlan }

func (*trustedDeviceCounterCapability) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "capability/postgres", ContractID: "capability.one-use", Version: 1}
}
func (c *trustedDeviceCounterCapability) ReserveCapability(_ context.Context, w kernel.CapabilityReservationWork) error {
	binding, err := w.Binding(c)
	if err != nil || binding.Plan != c.child || binding.PreviousGeneration != 0 {
		return identity.ConflictError{}
	}
	return nil
}
func (*trustedDeviceCounterCapability) RebindCapability(context.Context, kernel.CapabilityReservationWork) error {
	return identity.UnavailableError{}
}
func (*trustedDeviceCounterCapability) RecoverParticipant(context.Context, kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	return kernel.RecoveryUnknown, identity.UnavailableError{}
}
func (*trustedDeviceCounterCapability) ReleaseCapability(context.Context, kernel.CapabilityReleaseWork) error {
	return identity.UnavailableError{}
}
func (*trustedDeviceCounterCapability) ApplyCapability(context.Context, kernel.CapabilityApplyWork) error {
	return identity.UnavailableError{}
}
func (*trustedDeviceCounterCapability) FinalizeCapability(context.Context, kernel.CapabilityFinalizeWork) error {
	return identity.UnavailableError{}
}

func testNativeTrustedDeviceUseCounters(t *testing.T, ctx context.Context, pool *database.Pool, prepareLegacy func(*Repository, string, ...time.Time) (*kernel.Coordinator, identity.CommandBinding, identity.Command, kernel.CommandPlan)) {
	t.Helper()
	for _, profile := range []struct {
		name, schema string
		optional     bool
	}{
		{"protected-only", "device_counter_store", false},
		{"retained-optional-histories", "device_counter_optional_store", true},
	} {
		t.Run(profile.name, func(t *testing.T) {
			base, err := (CounterMigrationSource{Base: ReservationMigrationSource{Base: IssuanceIDMigrationSource{Base: MigrationSource{Schema: profile.schema, Version: 20}, Version: 21}, Version: 22}, Version: 23}).Load(ctx)
			if err != nil {
				t.Fatal(err)
			}
			apply := func(history []migrations.Migration) {
				t.Helper()
				for _, migration := range history {
					tx, err := pool.Raw().Begin(ctx)
					if err != nil {
						t.Fatal(err)
					}
					if _, err := tx.Exec(ctx, migration.UpSQL()); err != nil {
						_ = tx.Rollback(ctx)
						t.Fatal("counter migration stage", migration.Name(), err)
					}
					if err := tx.Commit(ctx); err != nil {
						t.Fatal(err)
					}
				}
			}
			apply(base)
			cfg := protectedConfig(t)
			cfg.Schema = profile.schema
			repository, err := NewRepository(cfg)
			if err != nil {
				t.Fatal(err)
			}
			legacyCoordinator, binding, legacy, plan := prepareLegacy(repository, profile.schema+"-legacy")
			reservation, _, err := legacyCoordinator.ReserveCommand(ctx, binding, legacy, plan)
			if err != nil {
				t.Fatal(err)
			}
			work, err := legacyCoordinator.Begin(ctx, reservation)
			if err != nil {
				t.Fatal(err)
			}
			result, err := legacyCoordinator.ApplyFeature(ctx, work, legacy)
			if err != nil {
				_, _ = legacyCoordinator.Abort(work, err)
				t.Fatal(err)
			}
			if result, err := legacyCoordinator.Commit(work, result); err != nil || result.Outcome != identity.CommitOutcomeCommitted {
				t.Fatal("populated predecessor reservation", err)
			}
			var retained [][2]string
			if profile.optional {
				for _, source := range []migrations.Source{
					VerificationCounterMigrationSource{Schema: profile.schema, Version: 39},
					MFACompletionCounterMigrationSource{Schema: profile.schema, Version: 66},
					MFARecoveryCounterMigrationSource{Schema: profile.schema, Version: 67},
					MFALoginSendCounterMigrationSource{Schema: profile.schema, Version: 68},
					MFAOTPCompletionCounterMigrationSource{Schema: profile.schema, Version: 69},
					EmailChangeCounterMigrationSource{Schema: profile.schema, Version: 70},
					PasskeySignupCounterMigrationSource{Schema: profile.schema, Version: 71},
				} {
					history, err := source.Load(ctx)
					if err != nil {
						t.Fatal(err)
					}
					apply(history)
				}
				retained = [][2]string{{"identity.email.verification-confirm", "capability"}, {"identity.email.change-confirm", "capability"}, {"identity.mfa.totp-verify", "capability"}, {"identity.mfa.recovery-use", "capability"}, {"identity.mfa.otp-verify", "capability"}, {"identity.mfa.otp-send", "browser-flow"}, {"identity.passkey.register-options", "device"}, {"identity.passkey.register-verify", "browser-flow"}}
			}
			insert := "INSERT INTO " + profile.schema + `.counter_windows VALUES('device-retained',$1,$2,$3,2,900000000,'2026-10-13 18:00:00Z','2026-10-13 18:15:00Z')`
			key := "rc1:7:" + base64.RawURLEncoding.EncodeToString(make([]byte, 32))
			for _, pair := range retained {
				if _, err := pool.Raw().Exec(ctx, insert, pair[0], pair[1], key); err != nil {
					t.Fatal("retained optional dimension unavailable", pair, err)
				}
			}
			snapshot := strings.ReplaceAll(`SELECT jsonb_build_array(
 (SELECT COALESCE(jsonb_agg(to_jsonb(w) ORDER BY tenant_id,operation,dimension,counter_id),'[]') FROM @schema@.counter_windows w),
 (SELECT COALESCE(jsonb_agg(to_jsonb(a) ORDER BY tenant_id,operation,dimension,key_version,key_id),'[]') FROM @schema@.counter_aliases a),
 (SELECT COALESCE(jsonb_agg(to_jsonb(c) ORDER BY command_id),'[]') FROM @schema@.counter_charges c),
 (SELECT COALESCE(jsonb_agg(to_jsonb(s) ORDER BY command_id,dimension),'[]') FROM @schema@.counter_snapshots s),
 (SELECT COALESCE(jsonb_agg(to_jsonb(k) ORDER BY tenant_id,operation,key_version),'[]') FROM @schema@.counter_key_history k))::text`, "@schema@", profile.schema)
			var before, after string
			if err := pool.Raw().QueryRow(ctx, snapshot).Scan(&before); err != nil {
				t.Fatal(err)
			}
			forward, err := (TrustedDeviceUseCounterMigrationSource{Schema: profile.schema, Version: 72}).Load(ctx)
			if err != nil {
				t.Fatal(err)
			}
			for stage := 0; stage <= len(forward); stage++ {
				if stage != 0 {
					apply(forward[stage-1 : stage])
					if err := pool.Raw().QueryRow(ctx, snapshot).Scan(&after); err != nil || before != after {
						t.Fatal("migration changed retained counter evidence", stage, err)
					}
				}
				coordinator, binding, command, plan := prepareTrustedDeviceCounterReservation(t, pool, repository, profile.schema+"-device")
				var reservation kernel.Reservation
				reservation, _, err = coordinator.ReserveCommand(ctx, binding, command, plan)
				if stage < len(forward) {
					if err == nil {
						t.Fatal("device reservation admitted before staged cutover", stage, err)
					}
					// Confirm the actual storage boundary independently of the
					// coordinator's deliberately redacted public error.
					_, storageErr := pool.Raw().Exec(ctx, insert, "identity.mfa.trusted-device-use", "capability", key)
					var check *pgconn.PgError
					if !errors.As(storageErr, &check) || check.Code != "23514" || check.ConstraintName != "counter_windows_dimension_check" {
						t.Fatal("pre-cutover failure is not the original dimension check", stage, storageErr)
					}
					if err := pool.Raw().QueryRow(ctx, snapshot).Scan(&after); err != nil || before != after {
						t.Fatal("failed reservation left partial counter evidence", stage, err)
					}
					continue
				}
				if err != nil {
					t.Fatal("actual trusted-device reservation failed after cutover", err)
				}
				// Execution admits the charge against the completion the Work
				// selected, then reaches the fixture feature, whose apply is
				// deliberately unavailable; a refused admission is forbidden.
				w, err := coordinator.Begin(ctx, reservation)
				if err != nil {
					t.Fatal(err)
				}
				_, err = coordinator.ApplyFeature(ctx, w, command)
				coordinator.Abort(w, identity.UnavailableError{})
				var forbidden identity.ForbiddenError
				var unavailable identity.UnavailableError
				if errors.As(err, &forbidden) || !errors.As(err, &unavailable) {
					t.Fatal("the trusted-device charge was not admitted against its own completion", err)
				}
			}
			var capabilities, sessions, charges, snapshots int
			query := strings.ReplaceAll(`SELECT
 (SELECT count(*) FROM @schema@.counter_windows WHERE tenant_id=$1 AND dimension='capability'),
 (SELECT count(*) FROM @schema@.counter_windows WHERE tenant_id=$1 AND dimension='session'),
 (SELECT count(*) FROM @schema@.counter_charges WHERE tenant_id=$1 AND allowed),
 (SELECT count(*) FROM @schema@.counter_snapshots s JOIN @schema@.counter_charges c USING(command_id) WHERE c.tenant_id=$1)`, "@schema@", profile.schema)
			if err := pool.Raw().QueryRow(ctx, query, profile.schema+"-device").Scan(&capabilities, &sessions, &charges, &snapshots); err != nil || capabilities != 1 || sessions != 0 || charges != 1 || snapshots != 4 {
				t.Fatal("real reservation lost original-child snapshots or invented a session", err, capabilities, sessions, charges, snapshots)
			}
			for _, pair := range retained {
				if _, err := pool.Raw().Exec(ctx, strings.Replace(insert, "'device-retained'", "'device-retained-after'", 1), pair[0], pair[1], key); err != nil {
					t.Fatal("cutover lost optional history admission", pair, err)
				}
			}
		})
	}
}

func prepareTrustedDeviceCounterReservation(t *testing.T, pool *database.Pool, repository *Repository, tenant string) (*kernel.Coordinator, identity.CommandBinding, identity.Command, kernel.CommandPlan) {
	t.Helper()
	_, original, subject, child, completion, _ := trustedDeviceUseCounterFixture(t)
	spec, _ := original.Feature()
	spec.Binding.TenantID = identity.TenantID(tenant)
	command, err := identity.NewFeaturePreAuthCommand(spec, auth.NewBearerCredential(strings.Repeat("A", 43)))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	child.ExpiresAt, child.ReplayKeyVersion, child.ReplayDigest, child.ProofFingerprint = now.Add(5*time.Minute).Truncate(time.Second), 1, [32]byte{1}, [32]byte{2}
	command, counters, err := repository.PrepareMFACompletionCommandCounters(command, risk.Subject{User: subject.User, Network: subject.Network}, child, completion, now)
	if err != nil {
		t.Fatal(err)
	}
	directory, err := kernel.NewRepository(pool, kernel.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	feature := &trustedDeviceCounterFeature{child: child, completion: completion}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{directory, &issuanceAudit{}, &issuanceOutbox{}, feature, repository, &trustedDeviceCounterCapability{child: child}})
	if err != nil {
		t.Fatal(err)
	}
	coordinator, err := kernel.NewCoordinator(pool, registry, kernel.CoordinatorConfig{MaximumDuration: 2 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}, QueryPolicy: &kernel.CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 1, Authorization: issuanceQueryPolicy{}}})
	if err != nil {
		t.Fatal(err)
	}
	spec, _ = command.Feature()
	binding := spec.Binding
	builder, _ := audit.NewBuilder(audit.BuilderConfig{})
	record, err := builder.Build(audit.RecordInput{OccurredAt: now, Action: binding.OperationID, Outcome: audit.OutcomeSucceeded, Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: string(binding.ActorID)}, Subject: audit.SubjectInput{Type: "authentication_attempt", ID: binding.AnonymousFlowID}, Context: audit.ContextInput{TenantID: tenant, CorrelationID: binding.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: binding.PolicyID, Version: "1"}, Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"command.id": string(binding.CommandID), "aggregate.type": "authentication_attempt", "aggregate.id": binding.AnonymousFlowID, "aggregate.before_version": "0", "aggregate.after_version": "0", "retention.class": "protected"}})
	if err != nil {
		t.Fatal(err)
	}
	digest, err := kernel.FeatureAuditBindingDigest(binding, spec.Operation, "authentication_attempt", record)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := coordinator.PrepareCommandPlan(binding, command, kernel.CommandPlan{Contributors: registry.Descriptors(), SubjectType: "authentication_attempt", Feature: &kernel.FeatureRegistration{Contributor: feature.Descriptor(), Operation: spec.Operation}, CommandCounters: &counters, Capability: &child, MFACompletion: &completion, Lifecycle: &kernel.LifecyclePlan{EventType: "session.created.v1"}, Audits: []kernel.AuditPlan{{EventType: binding.OperationID, SchemaVersion: 1, Required: true, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionPolicyVersion: 1, RetentionClass: "protected", BindingDigest: digest}}})
	if err != nil {
		t.Fatal("prepare trusted-device counter reservation", err)
	}
	return coordinator, binding, command, plan
}
