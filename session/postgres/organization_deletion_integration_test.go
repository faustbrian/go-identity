//go:build integration

package postgres

import (
	"context"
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
	scope := OrganizationDeletionScope{TenantID: s.TenantID, OrganizationID: "deleted-org", CascadeID: cascade, Generation: 1, ContractVersion: 1, EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", OrganizationCredentialVersion: 4}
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
	selectOrganization("deleted-org")
	got := apply()
	if len(got.Revoked) != 1 || got.Revoked[0] != s.SessionID || got.Remaining || state() != "revoked" {
		t.Fatal("the deleted organization's session was not revoked", got.Revoked, got.Remaining, state())
	}
	r := got.Acknowledgement.Record()
	if !got.Acknowledgement.Valid() || r.ConsumerID != OrganizationDeletionSessionConsumerID || r.Status != identity.LifecycleAcknowledgementApplied || r.CheckpointVersion != 4 || r.EventID != scope.EventID || r.CascadeID != cascade {
		t.Fatal("the session consumer did not acknowledge applied with the organization epoch", r)
	}
	if ids, err := consumer.RevokedSessions(ctx, scope, "", 10); err != nil || len(ids) != 1 || ids[0] != s.SessionID {
		t.Fatal("the revoked session is not listed for cache invalidation", ids, err)
	}
	if ids, err := consumer.RevokedSessions(ctx, scope, s.SessionID, 10); err != nil || len(ids) != 0 {
		t.Fatal("the revoked-session page did not advance", ids, err)
	}
	if again := apply(); len(again.Revoked) != 0 || !again.Acknowledgement.Valid() {
		t.Fatal("a repeated pass was not idempotent", again.Revoked)
	}
}
