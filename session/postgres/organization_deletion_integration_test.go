//go:build integration

package postgres

import (
	"context"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
)

// A session that selected the deleted organization is revoked and the
// consumer acknowledges applied with the organization's credential epoch; a
// session of another organization stays active.
func testOrganizationDeletionSessions(t *testing.T, ctx context.Context, pool *database.Pool, c SessionServiceConfig, original session.Session) {
	t.Helper()
	s, _ := original.Bindings()
	before, _, err := encodeRecord(original)
	if err != nil {
		t.Fatal(err)
	}
	selectOrganization := func(org string) {
		t.Helper()
		spec := s
		vector, _ := spec.Authority.Bindings()
		vector.ActiveOrganizationID = org
		vector.Organization = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: "organization:" + org, Version: 3}}
		spec.Authority, _ = session.NewAuthoritySnapshot(vector)
		selected, err := session.NewSession(spec)
		if err != nil {
			t.Fatal(err)
		}
		payload, _, err := encodeRecord(selected)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Raw().Exec(ctx, `UPDATE session_store.sessions SET record=$1,state='active' WHERE tenant_id=$2 AND session_id=$3`, payload, string(s.TenantID), s.SessionID); err != nil {
			t.Fatal(err)
		}
	}
	defer func() {
		if _, err := pool.Raw().Exec(context.WithoutCancel(ctx), `UPDATE session_store.sessions SET record=$1,state='active' WHERE tenant_id=$2 AND session_id=$3`, before, string(s.TenantID), s.SessionID); err != nil {
			t.Error(err)
		}
	}()
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(1, [32]byte{47})
	if err != nil {
		t.Fatal(err)
	}
	consumer, err := NewOrganizationDeletionSessionConsumer(pool, OrganizationDeletionSessionConsumerConfig{Repository: c.Repository, EvidenceKey: key, Limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	cascade, err := identity.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	scope := OrganizationDeletionScope{TenantID: s.TenantID, OrganizationID: "deleted-org", CascadeID: cascade, Generation: 1, ContractVersion: 1, EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}
	// The organization owner's table, in its shape the consumer reads, with
	// the credential epoch archive advanced to 4.
	for _, statement := range []string{
		`CREATE SCHEMA IF NOT EXISTS organization`,
		`CREATE TABLE IF NOT EXISTS organization.organizations(tenant_id text NOT NULL,organization_id text NOT NULL,state text NOT NULL,credential_version numeric NOT NULL,PRIMARY KEY(tenant_id,organization_id))`,
		`INSERT INTO organization.organizations(tenant_id,organization_id,state,credential_version) VALUES('` + string(s.TenantID) + `','deleted-org','archived',4) ON CONFLICT DO NOTHING`,
	} {
		if _, err := pool.Raw().Exec(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	index, err := (OrganizationDeletionSessionIndexMigrationSource{Schema: "session_store", Version: 1}).Load(ctx)
	if err != nil || len(index) != 1 {
		t.Fatal("index migration", err)
	}
	if _, err := pool.Raw().Exec(ctx, strings.ReplaceAll(organizationDeletionSessionIndexSQL, "@schema@", "session_store")); err != nil {
		t.Fatal("install the selected-organization index", err)
	}
	apply := func() OrganizationDeletionSessionResult {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
		got, err := consumer.Apply(ctx, tx, scope)
		if err != nil {
			t.Fatal(err)
		}
		if err = tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		return got
	}
	state := func() string {
		t.Helper()
		var v string
		if err := pool.Raw().QueryRow(ctx, `SELECT state FROM session_store.sessions WHERE tenant_id=$1 AND session_id=$2`, string(s.TenantID), s.SessionID).Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	selectOrganization("other-org")
	if got := apply(); len(got.Revoked) != 0 || got.Remaining || !got.Acknowledgement.Valid() || state() != "active" {
		t.Fatal("another organization's session was revoked", got.Revoked, state())
	}
	// Two sessions selected the deleted organization: a one-session pass
	// revokes one and reports the other remaining, without acknowledging.
	selectOrganization("deleted-org")
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO session_store.sessions(tenant_id,session_id,user_id,family_id,version,family_version,state,digest_version,digest,expires_at,record)
SELECT tenant_id,'zz-second-session',user_id,family_id,version,family_version,'active',digest_version,sha256(digest),expires_at,jsonb_set(record,'{SessionID}','"zz-second-session"') FROM session_store.sessions WHERE tenant_id=$1 AND session_id=$2`, string(s.TenantID), s.SessionID); err != nil {
		t.Fatal("add a second selected session", err)
	}
	defer func() {
		if _, err := pool.Raw().Exec(context.WithoutCancel(ctx), `DELETE FROM session_store.sessions WHERE tenant_id=$1 AND session_id='zz-second-session'`, string(s.TenantID)); err != nil {
			t.Error(err)
		}
	}()
	first := apply()
	if len(first.Revoked) != 1 || first.Revoked[0] != s.SessionID || !first.Remaining || first.Acknowledgement.Valid() {
		t.Fatal("a full pass did not report the remaining session", first.Revoked, first.Remaining)
	}
	got := apply()
	if len(got.Revoked) != 1 || got.Revoked[0] != "zz-second-session" || got.Remaining {
		t.Fatal("the second pass did not revoke the remaining session", got.Revoked, got.Remaining)
	}
	if state() != "revoked" {
		t.Fatal("the deleted organization's session was not revoked", state())
	}
	r := got.Acknowledgement.Record()
	if !got.Acknowledgement.Valid() || r.ConsumerID != OrganizationDeletionSessionConsumerID || r.Status != identity.LifecycleAcknowledgementApplied || r.CheckpointVersion != 4 || r.EventID != scope.EventID || r.CascadeID != cascade {
		t.Fatal("the session consumer did not acknowledge applied with the organization epoch", r)
	}
	if ids, err := consumer.RevokedSessions(ctx, scope, "", 10); err != nil || len(ids) != 2 || ids[0] != s.SessionID || ids[1] != "zz-second-session" {
		t.Fatal("the revoked sessions are not listed for cache invalidation", ids, err)
	}
	if ids, err := consumer.RevokedSessions(ctx, scope, "zz-second-session", 10); err != nil || len(ids) != 0 {
		t.Fatal("the revoked-session page did not advance", ids, err)
	}
	if again := apply(); len(again.Revoked) != 0 || !again.Acknowledgement.Valid() {
		t.Fatal("a repeated pass was not idempotent", again.Revoked)
	}
}
