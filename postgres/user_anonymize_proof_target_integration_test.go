//go:build integration

package postgres

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

type anonymizationProofFixtureOwner struct{ scopeFeatureParticipant }

func (*anonymizationProofFixtureOwner) Descriptor() ContributorDescriptor {
	return ContributorDescriptor{Owner: "identity/password/postgres", ContractID: "identity.password.reauthentication", Version: 1}
}

func TestUserAnonymizeProofTargetNativeFence(t *testing.T) {
	ctx, pool := lifecyclePositionDatabase(t)
	installUnlinkPreparationHistory(t, ctx, pool, PrivacyExportMigrationSource{Base: StatusMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11})
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version,authority_version,privacy_epoch,legal_hold_version) VALUES
 ('test-tenant','test-admin','active',1,1,1,1),('test-tenant','target-user','suspended',3,5,7,9),
	('other-tenant','absent-user','active',3,5,7,9)`); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		edit func(*identity.UserAnonymizeCommandSpec)
	}{
		{name: "current"},
		{name: "target only exists outside tenant", edit: func(s *identity.UserAnonymizeCommandSpec) { s.Binding.UserID = "absent-user" }},
		{name: "stale user version", edit: func(s *identity.UserAnonymizeCommandSpec) { s.ExpectedUserVersion-- }},
		{name: "stale authority", edit: func(s *identity.UserAnonymizeCommandSpec) { s.ExpectedAuthorityVersion-- }},
		{name: "stale privacy epoch", edit: func(s *identity.UserAnonymizeCommandSpec) { s.ExpectedPrivacyEpoch-- }},
		{name: "stale hold", edit: func(s *identity.UserAnonymizeCommandSpec) { s.ExpectedLegalHoldVersion-- }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec := anonymizationProofIntent()
			if tc.edit != nil {
				tc.edit(&spec)
			}
			target, err := identity.NewUserAnonymizeCommand(spec)
			if err != nil {
				t.Fatal(err)
			}
			digest, err := UserAnonymizeProofDigest(target)
			if err != nil {
				t.Fatal(err)
			}
			owner := &anonymizationProofFixtureOwner{}
			op := identity.FeatureOperation{Owner: "identity/password", OperationID: "identity.password.verify", SchemaID: "password-verify", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
			b := spec.Binding
			b.CommandID = "AgICAgICAgICAgICAgICAg"
			b.UserID = identity.UserID(b.ActorID)
			b.OperationID, b.SchemaID, b.RecordID = op.OperationID, op.SchemaID, string(b.CommandID)
			text := func(name, value string) identity.FeatureField {
				return identity.FeatureField{Name: name, Value: identity.FeatureValue{Kind: identity.FeatureText, Text: value}}
			}
			source, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: b, Operation: op, Fields: []identity.FeatureField{
				text("proof.action", identity.UserAnonymizeOperation), text("proof.purpose", "identity.password.verify"),
				text("proof.audience", "fixture-audience."+base64.RawURLEncoding.EncodeToString(digest[:])),
				{Name: "proof.anonymize-intent", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest[:]}},
			}})
			if err != nil {
				t.Fatal(err)
			}
			registration := &FeatureRegistration{Operation: op, Contributor: owner.Descriptor()}
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(ctx)
			plan := &admittedKernelPlan{binding: b, feature: registration, fingerprint: [32]byte{1}}
			reservation := &reservationState{plan: plan, journal: journalReservation{generation: 1}}
			w := Work{state: &workState{ctx: ctx, tx: tx, binding: b, generation: 1, feature: registration,
				lifecycle:         &workLifecycle{plan: LifecyclePlan{EventType: "password.verified.v1", AfterVersion: 1}},
				featureInvocation: owner, featureApplying: true, featureApplyCommand: &source,
				execution: &domainExecution{reservation: reservation},
			}}
			if err := w.RequireUserAnonymizeProofTarget(ctx, owner, source, target); tc.edit == nil {
				if err != nil {
					t.Fatal("current native custody was denied", err)
				}
			} else if !errors.As(err, new(identity.ForbiddenError)) || w.state.failed == nil {
				t.Fatal("stale/missing target did not deny and poison Work", err)
			}
			if err := tx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestUserAnonymizeProofTargetPopulatedAccessPath(t *testing.T) {
	ctx, pool := lifecyclePositionDatabase(t)
	installUnlinkPreparationHistory(t, ctx, pool, PrivacyExportMigrationSource{Base: StatusMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11})
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version)
 SELECT CASE WHEN n<=24000 THEN 'dense-tenant' ELSE 'tenant-'||(n%8)::text END,
        'user-'||n::text,'active',1 FROM generate_series(1,32000) n;
ANALYZE identity.users`); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, tenant, actor, target string
	}{
		{"dense tenant", "dense-tenant", "user-17", "user-24000"},
		{"sparse tenant", "tenant-0", "user-24008", "user-32000"},
		{"absent target", "dense-tenant", "user-1", "user-absent"},
		{"absent tenant", "unknown-tenant", "user-1", "user-17"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for range 3 {
				tx, err := pool.Raw().Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				parameters, err := workParameters(lockUserAnonymizeProofSubjectsSQL, []any{tc.tenant, tc.actor, tc.target})
				if err != nil {
					_ = tx.Rollback(ctx)
					t.Fatal(err)
				}
				codecs := pgtype.NewMap()
				values, oids, formats, err := encodeWorkParameters(codecs, parameters)
				if err != nil {
					_ = tx.Rollback(ctx)
					t.Fatal(err)
				}
				rows := pgx.RowsFromResultReader(codecs, tx.Conn().PgConn().ExecParams(ctx,
					"EXPLAIN (ANALYZE, BUFFERS) "+lockUserAnonymizeProofSubjectsSQL, values, oids, formats, nil))
				lines, err := pgx.CollectRows(rows, pgx.RowTo[string])
				if rollbackErr := tx.Rollback(ctx); err != nil || rollbackErr != nil {
					t.Fatal("exact binding plan execution or rollback failed", err, rollbackErr)
				}
				plan := strings.Join(lines, "\n")
				if !strings.Contains(plan, "users_pkey") || !strings.Contains(plan, "LockRows") || strings.Contains(plan, "Seq Scan") {
					t.Fatal("anonymization proof lost bounded primary row selection", plan)
				}
				t.Log(plan)
			}
		})
	}
}
