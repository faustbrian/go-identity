//go:build integration

package postgres

import (
	"context"
	"testing"

	authority "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
)

func TestUserAnonymizePasswordWorkFencesAndRollsBack(t *testing.T) {
	ctx, pool := lifecyclePositionDatabase(t)
	base := PrivacyExportMigrationSource{Base: StatusMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11}
	installUnlinkPreparationHistory(t, ctx, pool, CredentialMigrationSource{Base: base, Version: 12})
	migration, err := authority.AuthoritySchemaMigration(13)
	if err != nil {
		t.Fatal(err)
	}
	const data = `INSERT INTO identity.global_authorities(authority_id,version) VALUES('deployment',1);
INSERT INTO identity.tenant_authorities(tenant_id,version,enabled) VALUES('test-tenant',1,true);
INSERT INTO identity.users(tenant_id,user_id,status,version,authority_version,privacy_epoch,legal_hold_version) VALUES
 ('test-tenant','test-admin','active',1,1,1,1),('test-tenant','target-user','active',3,5,7,9);
INSERT INTO identity.credential_references(tenant_id,user_id,credential_id,kind,owner,version,enabled)
 VALUES('test-tenant','test-admin','original-password',1,'identity/password',1,true);
INSERT INTO authorization_subject_authorities(tenant_id,policy_namespace,subject_id,version)
 VALUES('test-tenant','identity-self','test-admin',1);
CREATE TABLE public.test_anonymize_password_owner (used boolean NOT NULL);
INSERT INTO public.test_anonymize_password_owner VALUES(false);`
	if _, err := pool.Raw().Exec(ctx, directoryAuthoritySchemaSQL+migration.Up+data); err != nil {
		t.Fatal("seed physical authority and provisional test marker", err)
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
	directory := DirectoryAuthorityAdmission{Query: DirectoryAuthorityQuery{GlobalAuthorityID: "deployment", TenantID: spec.Binding.TenantID}, GlobalVersion: 1, TenantVersion: 1}
	credential := CredentialAdmission{Credential: identity.CredentialRef{TenantID: spec.Binding.TenantID, UserID: identity.UserID(spec.Binding.ActorID),
		ID: "original-password", Kind: identity.CredentialPassword, Owner: "identity/password", Version: 1},
		UserAuthorityVersion: 1, CredentialAuthorityVersion: 1, IdentifierAuthorityVersion: 1}
	policy := UserAuthorizationAdmission{Scope: authority.AuthorityScope{TenantID: "test-tenant", SubjectID: "test-admin", PolicyNamespace: "identity-self"}, Version: 1}
	for _, variant := range []struct {
		name        string
		version     uint64
		writes      int
		wantSuccess bool
	}{
		{"original fences and one write", 1, 1, true},
		{"stale actor authorization", 2, 1, false},
		{"successful callback without write", 1, 0, false},
		{"two attempted writes", 1, 2, false},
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
				lifecycle: &workLifecycle{plan: plan}, execution: &domainExecution{coordinator: coordinator, reservation: reservation}}}
			originalPolicy := policy
			originalPolicy.Version = variant.version
			err = consumeUserAnonymizePassword(ctx, w, func(call context.Context, h UserAnonymizePasswordWork) error {
				if err := h.RequireOriginal(call, directory, credential, originalPolicy); err != nil {
					return err
				}
				if _, err := h.DatabaseTime(call); err != nil {
					return err
				}
				// Fixture-only marker in the actual borrowed transaction. The
				// password adapter supplies the signed-record update in composition.
				for range variant.writes {
					if _, err := h.Exec(call, `UPDATE public.test_anonymize_password_owner SET used=true WHERE NOT used`); err != nil {
						return err
					}
				}
				_, err := h.DatabaseTime(call)
				return err
			})
			if (err == nil) != variant.wantSuccess || w.state.anonymizePasswordConsumed != variant.wantSuccess || (w.state.failed == nil) != variant.wantSuccess {
				t.Fatal("typed password phase returned the wrong provisional outcome", err)
			}
			if err := tx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			var used bool
			if err := pool.Raw().QueryRow(ctx, `SELECT used FROM public.test_anonymize_password_owner`).Scan(&used); err != nil || used {
				t.Fatal("rolling back borrowed Work retained the provisional write", err)
			}
		})
	}
}
