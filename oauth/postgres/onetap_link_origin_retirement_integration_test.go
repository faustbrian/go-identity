//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
)

// A disabled provider's signed-in link flows are retired like anonymous ones:
// pending and reserved link flows are consumed with their link grants revoked
// and custody erased, an already consumed one settles, and a retirement naming
// another user is refused.
func TestOneTapLinkOriginRetirementProviderDisableConsumesLinkFlows(t *testing.T) {
	f, operator, key, register := oneTapLinkRetirementFixture(t)
	ctx, pool := f.ctx, f.pool
	type original struct {
		flow   identity.PreAuthTransactionID
		origin identity.CommandID
		record session.PreAuthTransaction
	}
	start := func(name string) (original, identity.CommandBinding) {
		t.Helper()
		result, err := f.link.StartLink(ctx, f.request(t, name))
		flow, ok := result.Browser()
		if err != nil || !ok {
			t.Fatal("start the link flow", err)
		}
		record, err := sessionpg.ReadProviderPreAuth(ctx, pool.Raw(), f.start.Session, oneTapStartTenant, flow.FlowID, f.link.selected)
		if err != nil {
			t.Fatal(err)
		}
		op := kernel.OneTapLinkStartOperation()
		b := identity.CommandBinding{CommandID: result.CommandID, CorrelationID: string(result.CommandID), TenantID: oneTapStartTenant, UserID: oneTapLinkUser,
			ActorID: oneTapLinkUser, ActorKind: authorization.SubjectUser, RecordID: string(flow.FlowID), OperationID: op.OperationID, SchemaID: op.SchemaID,
			SchemaVersion: op.SchemaVersion, PolicyID: f.start.Issuance.PolicyID, PolicyVersion: f.start.Issuance.PolicyVersion}
		return original{flow: flow.FlowID, origin: result.CommandID, record: record}, b
	}
	transition := func(o original, b identity.CommandBinding, finalize bool) {
		t.Helper()
		callback, err := oneTapLinkCallbackBinding(b)
		if err != nil {
			t.Fatal(err)
		}
		use := sessionpg.PreAuthUse{Command: callback, Fingerprint: [32]byte{43}, Generation: 1}
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(context.Background())
		if err := sessionpg.ReserveOneTapLinkPreAuth(ctx, oneTapRetirementTestTx{tx}, f.start.Session, o.record, f.link.selected, use); err != nil {
			t.Fatal("reserve the link flow", err)
		}
		if finalize {
			if err := sessionpg.FinalizeOneTapLinkPreAuth(ctx, oneTapRetirementTestTx{tx}, f.start.Session, o.record, f.link.selected, use); err != nil {
				t.Fatal("consume the link flow", err)
			}
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	pending, _ := start("link-retire-pending")
	unattributed, _ := start("link-retire-unattributed")
	unattributedFlow, err := base64.RawURLEncoding.Strict().DecodeString(string(unattributed.flow))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE onetap_oauth.onetap_callback_grants SET origin_user_id=NULL WHERE tenant_id=$1 AND flow_id=$2`, oneTapStartTenant, unattributedFlow); err != nil {
		t.Fatal(err)
	}
	reserved, reservedBinding := start("link-retire-reserved")
	transition(reserved, reservedBinding, false)
	consumed, consumedBinding := start("link-retire-consumed")
	transition(consumed, consumedBinding, true)

	disable := ProviderAuthorityChange{Key: key, ExpectedVersion: 11, Next: ProviderAuthorityState{Version: 12, ProfileVersion: register.Next.ProfileVersion}, CommandID: providerAuthorityCommand(t)}
	disabled, err := operator.ApplyDisableCascade(ctx, disable, 0)
	if err != nil {
		t.Fatal("commit the provider-disable generation", err)
	}
	page, err := f.link.ListDisabledProviderOrigins(ctx, operator, OneTapRetirementDiscoveryRequest{SourceCommandID: disabled.Disable.CommandID, CascadeID: disabled.CascadeID, ScanLimit: 32})
	if err != nil {
		t.Fatal(err)
	}
	listed := map[identity.PreAuthTransactionID]identity.UserID{}
	for _, o := range page.Origins {
		listed[o.FlowID] = o.OriginUserID
	}
	for _, o := range []original{pending, reserved, consumed} {
		if listed[o.flow] != oneTapLinkUser {
			t.Fatal("discovery did not name the link flow's user", o.flow)
		}
	}
	if _, found := listed[unattributed.flow]; found || page.Unattributed != 1 {
		t.Fatal("a link row without its user was listed or not counted", page.Unattributed)
	}
	var forbiddenUnattributed identity.ForbiddenError
	for _, user := range []identity.UserID{oneTapLinkUser, oneTapLinkOtherUser} {
		if _, err := f.link.RetireDisabledProviderOrigin(ctx, operator, OneTapOriginRetirementRequest{CommandID: providerAuthorityCommand(t), OriginCommandID: unattributed.origin,
			FlowID: unattributed.flow, SourceCommandID: disabled.Disable.CommandID, CascadeID: disabled.CascadeID, OriginUserID: user}); !errors.As(err, &forbiddenUnattributed) {
			t.Fatal("a link row without its user was retired", user, err)
		}
	}

	// An anonymous owner of the same provider shares the custody table but
	// neither lists nor retires link flows.
	anonymousOwner, err := NewAssertionOneTapStartService(pool, f.start)
	if err != nil {
		t.Fatal(err)
	}
	anonymousPage, err := anonymousOwner.ListDisabledProviderOrigins(ctx, operator, OneTapRetirementDiscoveryRequest{SourceCommandID: disabled.Disable.CommandID, CascadeID: disabled.CascadeID, ScanLimit: 32})
	if err != nil || len(anonymousPage.Origins) != 0 {
		t.Fatal("an anonymous owner listed link flows", len(anonymousPage.Origins), err)
	}
	if _, err := anonymousOwner.RetireDisabledProviderOrigin(ctx, operator, OneTapOriginRetirementRequest{CommandID: providerAuthorityCommand(t), OriginCommandID: pending.origin,
		FlowID: pending.flow, SourceCommandID: disabled.Disable.CommandID, CascadeID: disabled.CascadeID}); !errors.As(err, &forbiddenUnattributed) {
		t.Fatal("an anonymous owner retired a link flow", err)
	}
	anonymousDrain, err := anonymousOwner.DrainDisabledProviderOrigins(ctx, operator, OneTapRetirementDiscoveryRequest{SourceCommandID: disabled.Disable.CommandID, CascadeID: disabled.CascadeID, ScanLimit: 32})
	if err != nil || anonymousDrain.Retired != 0 || anonymousDrain.Settled != 0 || len(anonymousDrain.Refused) != 0 {
		t.Fatal("an anonymous drain acted on link flows", anonymousDrain, err)
	}

	// A retirement naming another user, or no user, is refused with no effects.
	var forbidden identity.ForbiddenError
	for _, user := range []identity.UserID{oneTapLinkOtherUser, ""} {
		_, err := f.link.RetireDisabledProviderOrigin(ctx, operator, OneTapOriginRetirementRequest{CommandID: providerAuthorityCommand(t), OriginCommandID: pending.origin,
			FlowID: pending.flow, SourceCommandID: disabled.Disable.CommandID, CascadeID: disabled.CascadeID, OriginUserID: user})
		if !errors.As(err, &forbidden) {
			t.Fatal("a retirement naming the wrong user was not refused", user, err)
		}
	}
	if state, erased := oneTapLinkRetirementState(t, f, pending.flow); state != "issued" || erased {
		t.Fatal("a refused retirement changed the link flow", state, erased)
	}

	progress, err := f.link.DrainDisabledProviderOrigins(ctx, operator, OneTapRetirementDiscoveryRequest{SourceCommandID: disabled.Disable.CommandID, CascadeID: disabled.CascadeID, ScanLimit: 32})
	if err != nil || progress.Retired != 2 || progress.Settled != 1 || len(progress.Refused) != 0 || progress.Unattributed != 1 {
		t.Fatal("the drain did not retire the pending and reserved link flows and settle the consumed one", progress, err)
	}
	for _, o := range []original{pending, reserved} {
		if state, erased := oneTapLinkRetirementState(t, f, o.flow); state != "consumed" || !erased {
			t.Fatal("a link flow was not retired", o.flow, state, erased)
		}
		var revoked bool
		if err := pool.Raw().QueryRow(ctx, `SELECT state='revoked' AND uses=0 FROM public.capability_identity_one_use WHERE tenant_id=$1 AND origin_command_id=$2 AND purpose='identity.oauth.onetap-link-callback' AND subject_id=$3`,
			oneTapStartTenant, string(o.origin), oneTapLinkUser).Scan(&revoked); err != nil || !revoked {
			t.Fatal("the link grant was not revoked", err)
		}
	}
}

// The user column is added without rewriting the custody table, and new
// writes still enforce the directory ID shape.
func TestOneTapLinkCallbackGrantMigrationDoesNotRewrite(t *testing.T) {
	f := oneTapLinkSignedInFixture(t)
	ctx, pool := f.ctx, f.pool
	if _, err := f.link.StartLink(ctx, f.request(t, "link-migration-row")); err != nil {
		t.Fatal(err)
	}
	var before, after uint32
	if err := pool.Raw().QueryRow(ctx, `SELECT pg_relation_filenode('onetap_oauth.onetap_callback_grants')`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `ALTER TABLE onetap_oauth.onetap_callback_grants DROP CONSTRAINT onetap_callback_grants_origin_user_v1, DROP COLUMN origin_user_id`); err != nil {
		t.Fatal(err)
	}
	history, err := (OneTapLinkCallbackGrantMigrationSource{Schema: "onetap_oauth", Version: 42}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	if _, err := tx.Exec(ctx, history[0].UpSQL()); err != nil {
		t.Fatal(err)
	}
	if err := tx.QueryRow(ctx, `SELECT pg_relation_filenode('onetap_oauth.onetap_callback_grants')`).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if after != before {
		t.Fatal("adding the user column rewrote the custody table", before, after)
	}
	for _, bad := range []string{" bad", "", strings.Repeat("u", 129)} {
		if _, err := tx.Exec(ctx, `SAVEPOINT bad_user`); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, `UPDATE onetap_oauth.onetap_callback_grants SET origin_user_id=$1`, bad); err == nil {
			t.Fatal("a malformed user ID was written", len(bad))
		}
		if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT bad_user`); err != nil {
			t.Fatal(err)
		}
	}
}

func oneTapLinkRetirementState(t *testing.T, f oneTapLinkSignedIn, flow identity.PreAuthTransactionID) (string, bool) {
	t.Helper()
	id, err := base64.RawURLEncoding.Strict().DecodeString(string(flow))
	if err != nil {
		t.Fatal(err)
	}
	var state string
	var erased bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT state FROM onetap_sessions.preauth_transactions WHERE tenant_id=$1 AND flow_id=$2),
 (SELECT erased_at IS NOT NULL FROM onetap_oauth.onetap_callback_grants WHERE tenant_id=$1 AND flow_id=$3)`, oneTapStartTenant, string(flow), id).Scan(&state, &erased); err != nil {
		t.Fatal(err)
	}
	return state, erased
}

// oneTapLinkRetirementFixture is the signed-in link fixture with a registered
// provider authority and an operator that may retire the link owner's flows.
func oneTapLinkRetirementFixture(t *testing.T) (oneTapLinkSignedIn, *ProviderAuthorityOperator, ProviderAuthorityKey, ProviderAuthorityChange) {
	t.Helper()
	var operator *ProviderAuthorityOperator
	var key ProviderAuthorityKey
	var register ProviderAuthorityChange
	f := oneTapLinkSignedInFixtureWith(t, func(ctx context.Context, pool *database.Pool, c *OneTapStartConfig) {
		for _, source := range []migrations.Source{ProviderAuthorityMigrationSource{Schema: c.Schema, Version: 90}, ProviderDisableCascadeMigrationSource{Schema: c.Schema, Version: 91}, ProviderAuthorityOneTapProfileMigrationSource{Schema: c.Schema, Version: 92, ValidationVersion: 93}} {
			history, err := source.Load(ctx)
			if err != nil {
				t.Fatal(err)
			}
			for _, m := range history {
				if _, err := pool.Raw().Exec(ctx, m.UpSQL()); err != nil {
					t.Fatal(err)
				}
			}
		}
		authority, err := NewProviderAuthority(pool, c.Schema, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		operator, err = NewProviderAuthorityOperator(authority, c.Issuance.ActorID)
		if err != nil {
			t.Fatal(err)
		}
		key = ProviderAuthorityKey{TenantID: c.TenantID, ProviderID: c.Provider.ID()}
		register = ProviderAuthorityChange{Key: key, Next: ProviderAuthorityState{Version: 11, ProfileVersion: c.Provider.Profile().Version, Enabled: true}, CommandID: providerAuthorityCommand(t)}
		if _, err := operator.Apply(ctx, register); err != nil {
			t.Fatal(err)
		}
		if c.ProviderAuthority, err = NewOneTapProviderAuthority(authority, key, 11); err != nil {
			t.Fatal(err)
		}
		snapshot, err := authorization.NewSnapshot(9, authorization.DenyOverrides, authorization.PolicyDefinition{ID: oneTapStartPolicy, Revision: 9, Evaluator: oneTapRetirementApplicationPolicy{}})
		if err != nil {
			t.Fatal(err)
		}
		engine, err := authorization.NewEngine(snapshot)
		if err != nil {
			t.Fatal(err)
		}
		service, err := authorization.NewDecisionService(engine)
		if err != nil {
			t.Fatal(err)
		}
		query, admission := *c.Coordinator.QueryPolicy, *c.Coordinator.AdmissionPolicy
		query.Authorization, admission.Authorization = service, service
		c.Coordinator.QueryPolicy, c.Coordinator.AdmissionPolicy = &query, &admission
	})
	return f, operator, key, register
}
