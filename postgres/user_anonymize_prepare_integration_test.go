//go:build integration

package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

func anonymizePreparationService(t *testing.T, pool *database.Pool) *UserAnonymizeService[struct{}] {
	t.Helper()
	repository, err := NewRepository(pool, Config{MaximumDuration: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	registry, err := NewContributorRegistry([]Contributor{repository, &domainAuditPhase{}, &domainLifecyclePhase{}})
	if err != nil {
		t.Fatal(err)
	}
	policy := &CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 3, Authorization: queryDecision(func(_ context.Context, dc authorization.DecisionContext) (authorization.Decision, error) {
		return authorization.Decision{Outcome: authorization.Allow, Revision: dc.PolicyRevision}, nil
	})}
	coordinator, err := NewCoordinator(pool, registry, CoordinatorConfig{IssuanceWithoutPrivacy: true, MaximumDuration: 2 * time.Second, LeaseDuration: 5 * time.Second,
		CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}, AdmissionPolicy: policy, QueryPolicy: policy})
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewUserAnonymizeService(coordinator, repository, UserAnonymizeServiceConfig[struct{}]{
		RetentionPolicyVersion: 11, MaximumCascadeDuration: time.Hour, ConsumerContracts: testUserAnonymizeContracts(),
		PreparePassword: func(context.Context, identity.Command, struct{}) (UserAnonymizePasswordAdmission, error) {
			t.Fatal("original preparation attempted password admission")
			return nil, identity.UnavailableError{}
		},
		AdvanceFactor: func(context.Context, UserAnonymizeAuthorityWork) error {
			t.Fatal("original preparation attempted factor mutation")
			return identity.UnavailableError{}
		},
		AdvancePasskey: func(context.Context, UserAnonymizeAuthorityWork) error {
			t.Fatal("original preparation attempted passkey mutation")
			return identity.UnavailableError{}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return service
}

func installAnonymizePreparationHistory(t *testing.T, ctx context.Context, pool *database.Pool) {
	t.Helper()
	base := PrivacyExportMigrationSource{Base: StatusMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11}
	credentials := CredentialMigrationSource{Base: base, Version: 12}
	fence := UserAnonymizeFenceMigrationSource{Base: credentials, Version: 13, ValidationVersion: 14}
	installUnlinkPreparationHistory(t, ctx, pool, UserAnonymizeCascadeMigrationSource{Base: fence, Version: 15})
}

func TestUserAnonymizePrepareOriginalPrimaryIntent(t *testing.T) {
	ctx, pool := lifecyclePositionDatabase(t)
	installAnonymizePreparationHistory(t, ctx, pool)
	const seed = `INSERT INTO identity.users
 (tenant_id,user_id,status,version,authority_version,privacy_epoch,legal_hold,legal_hold_version,privacy_disposition) VALUES
 ('test-tenant','test-admin','active',1,1,1,false,1,'idle'),
 ('test-tenant','target-user','active',3,5,7,true,9,'idle'),
 ('other-tenant','target-user','active',13,15,17,false,19,'idle'),
 ('test-tenant','suspended-user','suspended',3,5,7,false,9,'idle'),
 ('test-tenant','banned-user','banned',3,5,7,false,9,'idle'),
 ('test-tenant','deleted-user','deleted',3,5,7,false,9,'idle'),
 ('test-tenant','anonymized-user','anonymized',3,5,7,false,9,'idle'),
 ('test-tenant','pending-user','suspended',3,5,7,true,9,'anonymization-pending'),
 ('test-tenant','deletion-user','suspended',3,5,7,false,9,'deletion-pending'),
 ('test-tenant','exhausted-user','active',18446744073709551615,5,7,false,9,'idle'),
 ('test-tenant','wide-user','active',18446744073709551614,18446744073709551614,18446744073709551614,true,18446744073709551615,'idle');`
	if _, err := pool.Raw().Exec(ctx, seed); err != nil {
		t.Fatal(err)
	}
	service := anonymizePreparationService(t, pool)
	snapshot := func() string {
		t.Helper()
		var value string
		if err := pool.Raw().QueryRow(ctx, `SELECT jsonb_agg(to_jsonb(u) ORDER BY tenant_id,user_id)::text FROM identity.users u`).Scan(&value); err != nil {
			t.Fatal(err)
		}
		return value
	}
	before := snapshot()
	for _, variant := range []struct {
		user        identity.UserID
		deny        bool
		unavailable bool
		wide        bool
	}{
		{user: "target-user"}, {user: "suspended-user"}, {user: "banned-user"}, {user: "wide-user", wide: true},
		{user: "deleted-user", deny: true}, {user: "anonymized-user", deny: true},
		{user: "pending-user", deny: true}, {user: "deletion-user", deny: true}, {user: "absent-user", deny: true},
		{user: "exhausted-user", unavailable: true},
	} {
		t.Run(string(variant.user), func(t *testing.T) {
			spec := anonymizationProofIntent()
			spec.Binding.UserID = variant.user
			_, caller := queryInputs(spec.Binding)
			caller.PolicyRevision = 3
			command, err := service.Prepare(ctx, spec.Binding, spec.Reason, caller)
			if variant.deny || variant.unavailable {
				if command != (identity.Command{}) || variant.deny && !errors.As(err, new(identity.ForbiddenError)) ||
					variant.unavailable && !errors.As(err, new(identity.UnavailableError)) {
					t.Fatal("ineligible target yielded original intent", err)
				}
				return
			}
			got, ok := command.UserAnonymize()
			spec.ConsumerManifestSHA256 = service.manifest
			if variant.wide {
				spec.ExpectedUserVersion, spec.ExpectedAuthorityVersion, spec.ExpectedPrivacyEpoch = ^uint64(0)-1, ^uint64(0)-1, ^uint64(0)-1
				spec.ExpectedLegalHoldVersion = ^uint64(0)
			}
			if err != nil || !ok || got != spec {
				t.Fatal("prepared command did not bind exact primary versions and configured manifest/retention", err)
			}
			if _, err := UserAnonymizeProofDigest(command); err != nil {
				t.Fatal("prepared original cannot bind native proof", err)
			}
		})
	}
	if before != snapshot() {
		t.Fatal("preparation changed primary user state")
	}
	var artifacts int
	if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM identity.identity_command_id_claims)+(SELECT count(*) FROM identity.commands)+
 (SELECT count(*) FROM identity.user_anonymize_cascades)+(SELECT count(*) FROM identity.user_anonymize_consumers)`).Scan(&artifacts); err != nil || artifacts != 0 {
		t.Fatal("preparation reserved or admitted mutation state", err)
	}
}

func TestUserAnonymizePreparePopulatedPrimaryAccessPath(t *testing.T) {
	ctx, pool := lifecyclePositionDatabase(t)
	installAnonymizePreparationHistory(t, ctx, pool)
	// Match the existing pending-admission fixture's 32,000-user tenant skew.
	const history = `INSERT INTO identity.users(tenant_id,user_id,status,version)
 SELECT CASE WHEN n<=24000 THEN 'dense-tenant' ELSE 'tenant-'||(n%8)::text END,
        'user-'||n::text,'active',1 FROM generate_series(1,32000) n;
ANALYZE identity.users;`
	if _, err := pool.Raw().Exec(ctx, history); err != nil {
		t.Fatal(err)
	}
	service := anonymizePreparationService(t, pool)
	var server string
	if err := pool.Raw().QueryRow(ctx, `SELECT current_setting('server_version')`).Scan(&server); err != nil {
		t.Fatal(err)
	}
	conn, err := pool.Raw().Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	description, err := conn.Conn().Prepare(ctx, "anonymize_preparation_types", prepareUserAnonymizeSQL)
	conn.Release()
	if err != nil || len(description.ParamOIDs) != 2 || description.ParamOIDs[0] != 25 || description.ParamOIDs[1] != 25 {
		t.Fatal("primary selector did not retain native text parameters", err)
	}
	t.Logf("PostgreSQL %s; 32,000 users, 24,000 in dense tenant and 1,000 per sparse tenant; text/string bindings; local warm-cache samples, no production traffic", server)
	for _, variant := range []struct {
		name, tenant, user string
		absent             bool
	}{
		{"dense", "dense-tenant", "user-24000", false},
		{"sparse", "tenant-0", "user-32000", false},
		{"absent-user", "dense-tenant", "user-absent", true},
		{"absent-tenant", "absent-tenant", "user-24000", true},
	} {
		t.Run(variant.name, func(t *testing.T) {
			binding := anonymizationProofIntent().Binding
			binding.TenantID, binding.UserID = identity.TenantID(variant.tenant), identity.UserID(variant.user)
			_, caller := queryInputs(binding)
			caller.PolicyRevision = 3
			for range 3 {
				rows, err := pool.Raw().Query(ctx, "EXPLAIN (ANALYZE, BUFFERS) "+prepareUserAnonymizeSQL, variant.tenant, variant.user)
				if err != nil {
					t.Fatal(err)
				}
				lines, err := pgx.CollectRows(rows, pgx.RowTo[string])
				if err != nil {
					t.Fatal(err)
				}
				plan := strings.Join(lines, "\n")
				expectedRows := "1"
				if variant.absent {
					expectedRows = "0"
				}
				onePointLookup := strings.Contains(plan, "rows="+expectedRows+" loops=1") || strings.Contains(plan, "rows="+expectedRows+".00 loops=1")
				if !strings.Contains(plan, "users_pkey") || !strings.Contains(plan, "Index Cond:") || strings.Contains(plan, "Seq Scan") ||
					!onePointLookup {
					t.Fatal("preparation was not a zero-or-one-row indexed primary lookup", plan)
				}
				start := time.Now()
				command, err := service.Prepare(ctx, binding, "retention-expired", caller)
				elapsed := time.Since(start)
				if variant.absent {
					if command != (identity.Command{}) || !errors.As(err, new(identity.ForbiddenError)) {
						t.Fatal("absent scoped target did not deny preparation", err)
					}
				} else if _, ok := command.UserAnonymize(); err != nil || !ok {
					t.Fatal("populated target did not prepare", err)
				}
				t.Logf("original preparation (policy + one indexed primary query), client elapsed=%s, parameter OIDs=%v\n%s", elapsed, description.ParamOIDs, plan)
			}
		})
	}
}
