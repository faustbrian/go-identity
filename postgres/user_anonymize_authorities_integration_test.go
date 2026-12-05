//go:build integration

package postgres

import (
	"context"
	"errors"
	"slices"
	"testing"

	authority "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
)

func TestUserAnonymizeAuthoritiesNativeOrderAndRollback(t *testing.T) {
	ctx, pool := lifecyclePositionDatabase(t)
	installUnlinkPreparationHistory(t, ctx, pool, MigrationSource{})
	migration, err := authority.AuthoritySchemaMigration(13)
	if err != nil {
		t.Fatal(err)
	}
	const data = `INSERT INTO authorization_subject_authorities(tenant_id,policy_namespace,subject_id,version) VALUES
 ('test-tenant','identity-self','target-user',6),('test-tenant','identity-self','test-admin',3),
 ('test-tenant','other-policy','target-user',11),('other-tenant','identity-self','target-user',13);
CREATE TABLE public.test_user_anonymize_authority(tenant_id text,user_id text,dimension text,version integer,
 PRIMARY KEY(tenant_id,user_id,dimension));
INSERT INTO public.test_user_anonymize_authority VALUES ('test-tenant','target-user','identity/mfa',1),('test-tenant','target-user','passkey',1);`
	if _, err := pool.Raw().Exec(ctx, migration.Up+data); err != nil {
		t.Fatal(err)
	}
	spec := anonymizationProofIntent()
	command, err := identity.NewUserAnonymizeCommand(spec)
	if err != nil {
		t.Fatal(err)
	}
	q, err := prepareUserAnonymizeClaim(command, [32]byte{31}, [32]byte{7})
	if err != nil {
		t.Fatal(err)
	}
	for _, variant := range []struct {
		name          string
		version       uint64
		passkeyDenies bool
		wantCalls     []string
	}{
		{"stale target authorization", 5, false, nil},
		{"rollback after second owner fails", 6, true, []string{anonymizeFactorOwner, anonymizePasskeyOwner}},
		{"all target authority changes", 6, false, []string{anonymizeFactorOwner, anonymizePasskeyOwner}},
	} {
		t.Run(variant.name, func(t *testing.T) {
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(ctx)
			plan := userAnonymizeLifecyclePlan(spec)
			registry := &ContributorRegistry{state: &contributorRegistryState{}}
			coordinator := &Coordinator{registry: registry}
			reservation := &reservationState{request: q, coordinator: coordinator, journal: journalReservation{generation: 1}}
			w := Work{state: &workState{ctx: ctx, tx: tx, binding: spec.Binding, generation: 1, registry: registry.state,
				lifecycle: &workLifecycle{plan: plan}, execution: &domainExecution{coordinator: coordinator, reservation: reservation},
				anonymizePasswordConsumed: true}} // The password owner is a separate native test.
			var called []string
			owner := func(name string) func(context.Context, UserAnonymizeAuthorityWork) error {
				return func(call context.Context, h UserAnonymizeAuthorityWork) error {
					called = append(called, name)
					bound, err := h.TargetFor(name)
					if err != nil || bound != spec {
						t.Fatal("leaf did not receive exact original target", err)
					}
					if variant.passkeyDenies && name == anonymizePasskeyOwner {
						return identity.ForbiddenError{}
					}
					// These are fixture marks; actual MFA and passkey storage are leaf-owned.
					count, err := h.Exec(call, `UPDATE public.test_user_anonymize_authority SET version=version+1
 WHERE tenant_id=$1 AND user_id=$2 AND dimension=$3`, string(bound.Binding.TenantID), string(bound.Binding.UserID), name)
					if err != nil || count != 1 {
						t.Fatal("fixture owner mark did not affect the exact target", err)
					}
					return nil
				}
			}
			err = advanceUserAnonymizeAuthorities(ctx, w, variant.version, owner(anonymizeFactorOwner), owner(anonymizePasskeyOwner))
			ok := variant.version == 6 && !variant.passkeyDenies
			if (err == nil) != ok || w.state.anonymizeAuthDone != ok || !slices.Equal(called, variant.wantCalls) {
				t.Fatal("authority effects had incorrect scope, ordering or closure", err, called)
			}
			if variant.version == 5 && !errors.As(err, new(identity.ConflictError)) {
				t.Fatal("stale exact target epoch lost its conflict", err)
			}
			if ok {
				var changed, leaves int
				if err := tx.QueryRow(ctx, `SELECT
 (SELECT count(*) FROM authorization_subject_authorities WHERE tenant_id='test-tenant' AND policy_namespace='identity-self' AND subject_id='target-user' AND version=7),
 (SELECT count(*) FROM public.test_user_anonymize_authority WHERE version=2)`).Scan(&changed, &leaves); err != nil || changed != 1 || leaves != 2 {
					t.Fatal("not all stage changes were held together", err)
				}
			}
			if err := tx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			var target, actor, sibling, foreign string
			var leaves int
			if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT version::text FROM authorization_subject_authorities WHERE tenant_id='test-tenant' AND policy_namespace='identity-self' AND subject_id='target-user'),
 (SELECT version::text FROM authorization_subject_authorities WHERE tenant_id='test-tenant' AND policy_namespace='identity-self' AND subject_id='test-admin'),
 (SELECT version::text FROM authorization_subject_authorities WHERE tenant_id='test-tenant' AND policy_namespace='other-policy' AND subject_id='target-user'),
 (SELECT version::text FROM authorization_subject_authorities WHERE tenant_id='other-tenant' AND policy_namespace='identity-self' AND subject_id='target-user'),
 (SELECT count(*) FROM public.test_user_anonymize_authority WHERE version<>1)`).Scan(&target, &actor, &sibling, &foreign, &leaves); err != nil ||
				target != "6" || actor != "3" || sibling != "11" || foreign != "13" || leaves != 0 {
				t.Fatal("aborted stage changed target/actor/sibling authority", err)
			}
		})
	}
}
