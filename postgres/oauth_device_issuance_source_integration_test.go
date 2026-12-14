//go:build integration

package postgres

import (
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
)

// This exercises the existing primary credential and authorization owners, not
// browser possession, session admission, device approval or a complete grant.
func TestOAuthDeviceIssuanceSourcePostgres(t *testing.T) {
	ctx, pool, _ := anonymousKernelDatabase(t)
	migration, err := authority.AuthoritySchemaMigration(2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, migration.Up); err != nil {
		t.Fatal(err)
	}
	_, _, credential, policy := deviceIssuanceSourceWork(t, "prepare")
	policy.Version = 1
	for _, statement := range []string{
		`INSERT INTO identity.users(tenant_id,user_id,status,version,authority_version,identifier_version,credential_version) VALUES($1,$2,'active',1,11,13,17)`,
		`INSERT INTO identity.credential_references(tenant_id,user_id,credential_id,kind,owner,version,enabled) VALUES($1,$2,'password-source',1,'identity/password',7,true)`,
	} {
		if _, err := pool.Raw().Exec(ctx, statement, string(credential.Credential.TenantID), string(credential.Credential.UserID)); err != nil {
			t.Fatal("original source credential fixture", err)
		}
	}
	if _, err := pool.Raw().Exec(ctx, `CREATE TABLE public.device_issuance_source_effect(attempt text PRIMARY KEY, actor_kind text NOT NULL, actor_id text NOT NULL, user_id text NOT NULL, flow_id text NOT NULL, operation_id text NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	setup, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackAuthorizationFixture(setup)
	if _, err := authority.InitializeAuthority(ctx, setup, policy.Scope, time.Second); err != nil {
		t.Fatal(err)
	}
	if err := setup.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, stage string
		stalePolicy bool
	}{
		{name: "prepare", stage: "prepare"},
		{name: "apply", stage: "apply"},
		{name: "stale authorization", stage: "apply", stalePolicy: true},
		{name: "final after denied attempt", stage: "final"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer rollbackAuthorizationFixture(tx)
			w, owner, credential, policy := deviceIssuanceSourceWork(t, tc.stage)
			policy.Version = 1
			w.state.ctx, w.state.tx = ctx, tx
			original := w.state.binding
			if tc.stalePolicy {
				if _, err := authority.AdvanceAuthority(ctx, tx, policy.Scope, 1, time.Second); err != nil {
					t.Fatal(err)
				}
			}
			binding, _, _, err := w.FeatureScope(owner)
			if err != nil {
				t.Fatal("original native issuance scope", err)
			}
			if _, err := w.Exec(ctx, `INSERT INTO public.device_issuance_source_effect(attempt,actor_kind,actor_id,user_id,flow_id,operation_id) VALUES($1,$2,$3,$4,$5,$6)`, tc.name, string(binding.ActorKind), string(binding.ActorID), string(binding.UserID), binding.AnonymousFlowID, binding.OperationID); err != nil {
				t.Fatal(err)
			}
			at, err := w.RequireOAuthDeviceIssuanceSource(ctx, owner, credential, policy)
			if tc.stalePolicy {
				if _, denied := errors.AsType[identity.ForbiddenError](err); !denied || !at.IsZero() || w.usable() == nil || w.state.binding != original {
					t.Fatal("stale original authorization left usable or relabeled issuance Work", err)
				}
				if err := tx.Rollback(ctx); err != nil {
					t.Fatal(err)
				}
				var count int
				if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM public.device_issuance_source_effect WHERE attempt=$1`, tc.name).Scan(&count); err != nil || count != 0 {
					t.Fatal("denied original source left a durable issuance effect", err)
				}
				return
			}
			if err != nil || at.IsZero() || w.usable() != nil || w.state.binding != original {
				t.Fatal("valid original source did not reach both owners without client relabeling", err)
			}
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			var actorKind, actorID, userID, flowID, operationID string
			if err := pool.Raw().QueryRow(ctx, `SELECT actor_kind,actor_id,user_id,flow_id,operation_id FROM public.device_issuance_source_effect WHERE attempt=$1`, tc.name).Scan(&actorKind, &actorID, &userID, &flowID, &operationID); err != nil {
				t.Fatal(err)
			}
			if actorKind != string(authorization.SubjectServiceAccount) || actorID != string(original.ActorID) || actorID != "screen-client" || userID != "" || flowID != original.RecordID || operationID != "identity.oauth-server.device-authorize" {
				t.Fatal("durable issuance effect lost original client, anonymous flow or closed purpose")
			}
		})
	}
}
