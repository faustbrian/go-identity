//go:build integration

package postgres

import (
	"bytes"
	"context"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

type phoneProvenanceCutoffPendingParticipant struct {
	phoneReservationProbe
	prepare func(context.Context, RequestKeyPreparationBinding, identity.RequestIntent) ([]byte, error)
}

func (p *phoneProvenanceCutoffPendingParticipant) PrepareRequestKey(ctx context.Context, binding RequestKeyPreparationBinding, intent identity.RequestIntent) ([]byte, error) {
	return p.prepare(ctx, binding, intent)
}

func TestPhonePasswordResetRequestPreparationProvenanceCutoffAllocation(t *testing.T) {
	ctx, pool := phonePreparationProvenanceDatabase(t)
	base := PhonePasswordResetRequestPreparationProvenanceMigrationSource{Version: 16, ValidationVersion: 17}
	history, err := base.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	installPhonePreparationProvenanceHistory(t, ctx, pool, history)
	scope := RequestKeyScope{TenantID: "phone-tenant", ActorID: "initiating-service-not-recipient", ActorKind: authorization.SubjectServiceAccount, Method: "POST", RouteID: phoneResetRequestOutputPurpose}
	intent, _ := identity.NewRequestIntent(nil)
	key := func(name string) identity.IdempotencyKey {
		t.Helper()
		out, err := identity.NewIdempotencyKey([]byte(name))
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	legacyOwner := &legacyPhonePreparationParticipant{}
	legacy := phonePreparationCoordinator(t, pool, false, legacyOwner)
	originalKey := key("legacy-before-cutoff")
	original, wire, err := legacy.ResolvePreparedRequestKey(ctx, scope, originalKey, intent, requestKeyCaller(scope), phoneResetRequestInputRegistration, legacyOwner)
	if err != nil {
		t.Fatal("legacy allocation before explicit cutoff", err)
	}
	var before string
	if err := pool.Raw().QueryRow(ctx, `SELECT to_jsonb(m)::text FROM identity.request_key_mappings m`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	history, err = (PhonePasswordResetRequestPreparationProvenanceCutoffMigrationSource{Base: base, Version: 18}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	installPhonePreparationProvenanceHistory(t, ctx, pool, history[len(history)-1:])
	// An existing-key conflict is not a new allocation, even when a caller's
	// missing-key read preceded the winning writer and the cutoff.
	if result, err := pool.Raw().Exec(ctx, `INSERT INTO identity.request_key_mappings
 (namespace,tenant_id,actor_id,actor_kind,method,route_id,key_digest,command_id,fingerprint,fingerprint_key_version,
 safe_fields,request_preparation_identity,request_preparation_ciphertext)
 SELECT namespace,tenant_id,actor_id,actor_kind,method,route_id,key_digest,decode(repeat('0f',16),'hex'),fingerprint,
 fingerprint_key_version,safe_fields,request_preparation_identity,request_preparation_ciphertext
 FROM identity.request_key_mappings
 ON CONFLICT(namespace,tenant_id,actor_id,actor_kind,method,route_id,key_digest) DO NOTHING`); err != nil || result.RowsAffected() != 0 {
		t.Fatal("existing canonical mapping conflict was treated as new allocation", err)
	}
	for range 2 {
		binding, replay, err := legacy.ResolvePreparedRequestKey(ctx, scope, originalKey, intent, requestKeyCaller(scope), phoneResetRequestInputRegistration, legacyOwner)
		if err != nil || binding != original || !bytes.Equal(replay, wire) {
			t.Fatal("cutoff changed original legacy replay", err)
		}
	}
	var after string
	if err := pool.Raw().QueryRow(ctx, `SELECT to_jsonb(m)::text FROM identity.request_key_mappings m`).Scan(&after); err != nil || before != after {
		t.Fatal("cutoff or replay rewrote historical mapping", err)
	}
	deniedKey := key("legacy-after-cutoff")
	if binding, escaped, err := legacy.ResolvePreparedRequestKey(ctx, scope, deniedKey, intent, requestKeyCaller(scope), phoneResetRequestInputRegistration, legacyOwner); err == nil || binding != (RequestKeyPreparationBinding{}) || escaped != nil {
		t.Fatal("post-cutoff legacy allocation escaped custody", err)
	}
	deniedDigest, err := deniedKey.Digest([32]byte{8})
	if err != nil {
		t.Fatal(err)
	}
	var count int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.request_key_mappings WHERE key_digest=$1`, deniedDigest[:]).Scan(&count); err != nil || count != 0 {
		t.Fatal("denied allocation retained a mapping", err)
	}
	owner := &phoneRequestPreparationParticipant{prepare: func(context.Context, RequestKeyPreparationBinding, identity.RequestIntent) ([]byte, identity.UserID, error) {
		return []byte{7}, "recipient-a", nil
	}}
	selected := phonePreparationCoordinator(t, pool, true, owner)
	known, prepared, err := selected.ResolvePreparedRequestKey(ctx, scope, key("known-after-cutoff"), intent, requestKeyCaller(scope), phoneResetRequestInputRegistration, owner)
	if err != nil || known == (RequestKeyPreparationBinding{}) || !bytes.Equal(prepared, []byte{7}) {
		t.Fatal("cutoff rejected provenance-capable allocation", err)
	}
	var subject string
	if err := pool.Raw().QueryRow(ctx, `SELECT phone_reset_request_preparation_subject_id FROM identity.request_key_mappings
 WHERE command_id=decode(translate($1,'-_','+/')||'==','base64')`, string(known.Admission.CommandID)).Scan(&subject); err != nil || subject != "recipient-a" {
		t.Fatal("known allocation lost original subject", err)
	}
	unrelated := scope
	unrelated.RouteID = "identity.unrelated"
	if admission, err := legacy.ResolveRequestKey(ctx, unrelated, key("unrelated-after-cutoff"), intent, requestKeyCaller(unrelated)); err != nil || admission == (RequestKeyAdmission{}) {
		t.Fatal("cutoff changed unrelated keyed allocation", err)
	}
}

func TestPhonePasswordResetRequestPreparationProvenanceCutoffPendingCandidate(t *testing.T) {
	ctx, pool := phonePreparationProvenanceDatabase(t)
	base := PhonePasswordResetRequestPreparationProvenanceMigrationSource{Version: 16, ValidationVersion: 17}
	history, err := base.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	installPhonePreparationProvenanceHistory(t, ctx, pool, history)
	scope := RequestKeyScope{TenantID: "phone-tenant", ActorID: "initiating-service-not-recipient", ActorKind: authorization.SubjectServiceAccount, Method: "POST", RouteID: phoneResetRequestOutputPurpose}
	intent, _ := identity.NewRequestIntent(nil)
	key, _ := identity.NewIdempotencyKey([]byte("pending-before-cutoff"))
	owner := &phoneProvenanceCutoffPendingParticipant{prepare: func(context.Context, RequestKeyPreparationBinding, identity.RequestIntent) ([]byte, error) {
		// Preparation runs outside SQL, so the migration can publish its cutoff
		// after this candidate starts but before its first mapping allocation.
		history, err := (PhonePasswordResetRequestPreparationProvenanceCutoffMigrationSource{Base: base, Version: 18}).Load(ctx)
		if err != nil {
			return nil, err
		}
		installPhonePreparationProvenanceHistory(t, ctx, pool, history[len(history)-1:])
		return []byte{8}, nil
	}}
	legacy := phonePreparationCoordinator(t, pool, false, owner)
	if binding, escaped, err := legacy.ResolvePreparedRequestKey(ctx, scope, key, intent, requestKeyCaller(scope), phoneResetRequestInputRegistration, owner); err == nil || binding != (RequestKeyPreparationBinding{}) || escaped != nil {
		t.Fatal("pending legacy candidate crossed allocation cutoff", err)
	}
	var count int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.request_key_mappings`).Scan(&count); err != nil || count != 0 {
		t.Fatal("pending denied candidate retained a mapping", err)
	}
}
