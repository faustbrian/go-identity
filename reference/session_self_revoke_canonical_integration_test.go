//go:build integration

package reference_test

import (
	"context"
	"encoding/base64"
	"net/http"
	"strconv"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
	identityoutbox "github.com/faustbrian/go-transactional-outbox/postgres/identity"
	"github.com/jackc/pgx/v5/stdlib"
)

type referenceCanonicalSessionLifecycleWitness struct{ proved bool }

func TestReferencePostgresCanonicalSelfRevokeLifecycle(t *testing.T) {
	witness := &referenceCanonicalSessionLifecycleWitness{}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, sessionSelfDeviceList: true, sessionSelfRevoke: true, canonicalSessionLifecycle: witness})
	if !witness.proved {
		t.Fatal("selected actual session lifecycle consumer did not run")
	}
}

func (*referenceCanonicalSessionLifecycleWitness) configure(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	if c.Session == nil || c.HTTPSession == nil || !c.HTTPSession.SelfRevoke {
		t.Fatal("canonical witness lost original sibling-revoke owner")
	}
	c.Session.CanonicalLifecycleHistory = true
	c.HTTPSession.CanonicalSelfRevokeLifecycle = true
}

func (*referenceCanonicalSessionLifecycleWitness) installHistory(t *testing.T, ctx context.Context, f liveStores, stores reference.StoreSet) {
	t.Helper()
	modules := []reference.ModuleID{"outbox/postgres/identity"}
	before, err := stores.ReferenceMigrationCheck(ctx, reference.ReferenceMigrationCheckRequest{Modules: modules})
	if err != nil || len(before.Statuses) != 1 || before.Statuses[0].Compatibility == reference.MigrationCompatible {
		t.Fatal("selected canonical suffix was not required before native installation", err)
	}
	// This is the existing upstream owner/ledger, including its nontransactional
	// unique-index step, never a Reference transaction or second installation.
	db := stdlib.OpenDB(*f.pool.Raw().Config().ConnConfig)
	defer db.Close()
	backend, err := migrationpg.New(db)
	if err != nil {
		t.Fatal(err)
	}
	backend, err = backend.ForNamespace("identity_outbox")
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(identityoutbox.CanonicalLifecycleMigrationSource{}, backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("actual canonical outbox history", err)
	}
	after, err := stores.ReferenceMigrationCheck(ctx, reference.ReferenceMigrationCheckRequest{Modules: modules})
	if err != nil || len(after.Statuses) != 1 || after.Statuses[0].Compatibility != reference.MigrationCompatible {
		t.Fatal("actual selected canonical owner was not migration compatible", err)
	}
}

func (w *referenceCanonicalSessionLifecycleWitness) prove(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, features reference.FeatureSet, client *http.Client, base, origin string, user identity.UserID, cookies []*http.Cookie, proof string, fresh func(...string) ([]*http.Cookie, string)) {
	t.Helper()
	before := map[string]bool{}
	rows, err := f.pool.Raw().Query(ctx, `SELECT command_id FROM session_store.session_revocations WHERE tenant_id=$1 AND user_id=$2 ORDER BY command_id LIMIT 65`, otpTenant, string(user))
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var command []byte
		if err := rows.Scan(&command); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		before[base64.RawURLEncoding.EncodeToString(command)] = true
	}
	err = rows.Err()
	rows.Close()
	if err != nil || len(before) > 64 {
		t.Fatal("bounded original native effects unavailable", err)
	}
	// Reuse the genuine two-login HTTPS proof: original cookie/CSRF, target
	// ownership/version denials, successful sibling cutoff, historical recovery
	// and the already-revoked repeat that must not mint another command.
	proveReferenceSelfSessionRevoke(t, ctx, features, client, base, origin, cookies, proof, fresh)
	rows, err = f.pool.Raw().Query(ctx, `SELECT j.command_id,j.session_id,j.before_version::text,j.after_version::text,s.version::text,s.record->>'Version',s.state,m.payload,m.topic,m.idempotency_key,b.canonical_event_id,b.effect_id
 FROM session_store.session_revocations j
 JOIN session_store.sessions s ON (s.tenant_id,s.session_id)=(j.tenant_id,j.session_id)
 JOIN public.identity_outbox_bindings b ON (b.tenant_id,b.command_id)=(j.tenant_id,j.command_id)
 JOIN public.outbox_messages m ON m.id=b.effect_id
 WHERE j.tenant_id=$1 AND j.user_id=$2 AND j.purpose='identity.session.revoke-one'
 ORDER BY j.command_id LIMIT 65`, otpTenant, string(user))
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var selected identity.LifecycleEnvelopeSpecV1
	added := 0
	for rows.Next() {
		var rawCommand, payload []byte
		var target, beforeText, afterText, storedVersion, payloadVersion, state, topic, key, eventID, transportID string
		if err := rows.Scan(&rawCommand, &target, &beforeText, &afterText, &storedVersion, &payloadVersion, &state, &payload, &topic, &key, &eventID, &transportID); err != nil {
			t.Fatal(err)
		}
		command := identity.CommandID(base64.RawURLEncoding.EncodeToString(rawCommand))
		if before[string(command)] {
			continue
		}
		added++
		envelope, err := identity.ParseLifecycleEnvelopeV1(payload)
		if err != nil {
			t.Fatal("actual selected native outbox omitted canonical envelope", err)
		}
		selected = envelope.Record()
		predecessor, err := strconv.ParseUint(beforeText, 10, 64)
		if err != nil || predecessor == 0 || predecessor == ^uint64(0) || afterText != strconv.FormatUint(predecessor+1, 10) || storedVersion != beforeText || payloadVersion != beforeText || state != "revoked" {
			t.Fatal("native revocation rewrote original session version or lost journal successor")
		}
		if selected.Schema != identity.LifecycleSessionRevokedV1 || selected.SchemaMajor != 1 || selected.SchemaMinor != 0 || selected.EventID == "" || string(selected.EventID) == string(command) || selected.CommandID != command || selected.TenantID != otpTenant || selected.AggregateKind != identity.LifecycleAggregateSessionV1 || selected.AggregateID != identity.SubjectID(target) || selected.AggregateVersion != predecessor+1 || selected.SessionRevoked.BeforeVersion != predecessor || selected.Actor.Kind != authorization.SubjectUser || selected.Actor.ID != identity.SubjectID(user) || selected.CorrelationID != command || selected.PolicyVersion != c.Session.Native.Execution.PolicyVersion || eventID != string(selected.EventID) || key != eventID || transportID == eventID || topic != string(selected.Schema) {
			t.Fatal("actual canonical event changed original identity/scope/native transition")
		}
	}
	if err := rows.Err(); err != nil || added != 1 {
		t.Fatal("selected commit/repeat did not retain exactly one original event and native journal", added, err)
	}
	rows.Close()
	owner, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	query := identity.RecoveryQuery{CommandID: selected.CommandID, TenantID: selected.TenantID, UserID: user, ActorID: identity.ActorID(user), ActorKind: authorization.SubjectUser, OperationID: session.RevokeOneOperation().OperationID, RecordID: string(selected.AggregateID)}
	caller := authorization.DecisionContext{PolicyRevision: authorization.Revision(selected.PolicyVersion), Request: authorization.Request{Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(user)}, Tenant: authorization.TenantID(selected.TenantID), Action: authorization.Action(query.OperationID), Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(user)}}}
	history, err := owner.RecoverSignOut(ctx, query, caller)
	if err != nil || history.Outcome != identity.CommitOutcomeCommitted || history.Feature == nil || *history.Feature != session.CanonicalRevokeOneOperation() || history.Binding.SchemaID != session.CanonicalRevokeOneOperation().SchemaID {
		t.Fatal("actual recovery did not retain the selected native schema", err)
	}
	w.proved = true
}

func (*referenceCanonicalSessionLifecycleWitness) disableHTTP(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	if c.Session == nil || !c.Session.CanonicalLifecycleHistory {
		t.Fatal("runtime disable lost required installed canonical history")
	}
	c.HTTPSession.CanonicalSelfRevokeLifecycle = false
}
