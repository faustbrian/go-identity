//go:build integration

package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/session"
)

func TestAccountSetReadContainerCurrentPrimaryProjection(t *testing.T) {
	ctx, pool, _ := anonymousSessionDatabase(t)
	history, err := (AccountSetMigrationSource{Schema: "session_store", Version: 138}).Load(ctx)
	if err != nil || len(history) != 1 {
		t.Fatal("load native account-set storage", err)
	}
	if _, err := pool.Raw().Exec(ctx, history[0].UpSQL()); err != nil {
		t.Fatal("install native account-set storage", err)
	}
	parent, members, credential, keys, _ := accountSetStorageFixture(t)
	var now time.Time
	if err := pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	parent.version = "1"
	parent.created = now.UTC().Add(-time.Minute).Format(storedTimeLayout)
	parent.expires = now.UTC().Add(time.Hour).Format(storedTimeLayout)
	want, err := parent.record(members)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := want.set.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `INSERT INTO session_store.session_account_sets
 (tenant_id,container_id,origin,audience,set_version,digest_version,digest,created_at,expires_at,active_session_id)
 VALUES($1,$2,$3,$4,1,$5,$6,$7,$8,$9)`, parent.tenant, parent.container, parent.origin, parent.audience,
		parent.digestVersion, parent.digest, parent.created, parent.expires, parent.active); err != nil {
		t.Fatal(err)
	}
	for _, member := range members {
		if _, err := tx.Exec(ctx, `INSERT INTO session_store.session_account_members
 (tenant_id,container_id,slot,session_id,family_id,user_id) VALUES($1,$2,$3,$4,$5,$6)`,
			parent.tenant, parent.container, int16(member.Slot), member.SessionID, member.FamilyID, string(member.UserID)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	// This routing-only fixture intentionally contains no member session or
	// principal: possession of the container cannot authenticate either one.
	owner := &AccountSetExecutor{pool: pool, config: AccountSetExecutorConfig{
		Origin: parent.origin, ContainerKeys: keys,
		Sessions: SessionServiceConfig{Repository: Config{Schema: "session_store", MaximumDuration: time.Second},
			Validation: session.ServiceConfig{Audience: parent.audience}},
	}}
	browser := AccountSetBrowser{Scope: spec.Scope(), Credential: credential}
	wantExpiry := want.expiresAt
	assertProjection := func(t *testing.T, want session.SessionSet) {
		t.Helper()
		got, expiresAt, err := owner.ReadContainer(ctx, browser)
		if err != nil || !equalAccountSets(got, want) || !expiresAt.Equal(wantExpiry) {
			t.Fatal("read changed the current primary projection or its original expiry", err)
		}
	}
	assertProjection(t, want.set)
	if _, err := pool.Raw().Exec(ctx, `UPDATE session_store.session_account_sets
 SET active_session_id=$3,set_version=2 WHERE tenant_id=$1 AND container_id=$2`, parent.tenant, parent.container, members[1].SessionID); err != nil {
		t.Fatal("commit the fixture's next primary selection", err)
	}
	parent.version, parent.active = "2", members[1].SessionID
	switched, err := parent.record(members)
	if err != nil {
		t.Fatal(err)
	}
	assertProjection(t, switched.set)
	wrongCredential, err := session.NewSessionSetCredential()
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name   string
		change func(*AccountSetBrowser)
	}{
		{"missing credential", func(b *AccountSetBrowser) { b.Credential = session.SessionSetCredential{} }},
		{"wrong credential", func(b *AccountSetBrowser) { b.Credential = wrongCredential }},
		{"absent container", func(b *AccountSetBrowser) { b.Scope.ContainerID = "absent-container" }},
		{"foreign tenant", func(b *AccountSetBrowser) { b.Scope.TenantID = "foreign-tenant" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			bad := browser
			test.change(&bad)
			assertAccountSetReadDenied(t, ctx, owner, bad, session.ErrSessionSetForbidden)
		})
	}
	for _, test := range []struct {
		name   string
		change func(*AccountSetBrowser)
	}{
		{"foreign origin", func(b *AccountSetBrowser) { b.Scope.Origin = "https://foreign.example" }},
		{"foreign audience", func(b *AccountSetBrowser) { b.Scope.Audience = "foreign-service" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			bad := browser
			test.change(&bad)
			assertAccountSetReadDenied(t, ctx, owner, bad, session.ErrInvalidInput)
		})
	}
	assertProjection(t, switched.set)
	parent.expires = now.UTC().Add(-time.Second).Format(storedTimeLayout)
	if _, err := pool.Raw().Exec(ctx, `UPDATE session_store.session_account_sets
 SET expires_at=$3 WHERE tenant_id=$1 AND container_id=$2`, parent.tenant, parent.container, parent.expires); err != nil {
		t.Fatal("expire only the disposable projection fixture", err)
	}
	assertAccountSetReadDenied(t, ctx, owner, browser, session.ErrSessionSetForbidden)
	assertAccountSetReadDenied(t, nil, owner, browser, session.ErrInvalidInput)
	assertAccountSetReadDenied(t, ctx, nil, browser, session.ErrInvalidInput)
	assertAccountSetReadDenied(t, ctx, &AccountSetExecutor{}, browser, session.ErrInvalidInput)
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	assertAccountSetReadDenied(t, canceled, owner, browser, context.Canceled)
}

func assertAccountSetReadDenied(t *testing.T, ctx context.Context, owner *AccountSetExecutor, browser AccountSetBrowser, want error) {
	t.Helper()
	got, expiresAt, err := owner.ReadContainer(ctx, browser)
	if !errors.Is(err, want) || got != (session.SessionSet{}) || !expiresAt.IsZero() {
		t.Fatal("rejected read disclosed routing data or lost its typed error", err)
	}
}
