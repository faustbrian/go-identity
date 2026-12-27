//go:build integration

package postgres

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
)

func phoneSuppressionCoordinator(t *testing.T, pool *database.Pool, owner RequestKeyPreparationContributor) *Coordinator {
	t.Helper()
	registry, err := NewContributorRegistry([]Contributor{owner})
	if err != nil {
		t.Fatal(err)
	}
	policy := CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 9, Authorization: queryDecision(func(_ context.Context, dc authorization.DecisionContext) (authorization.Decision, error) {
		return authorization.Decision{Outcome: authorization.Allow, Revision: dc.PolicyRevision}, nil
	})}
	keys, err := NewRequestKeyConfig("phone-provenance", [32]byte{8}, policy)
	if err != nil {
		t.Fatal(err)
	}
	keys.PhonePasswordResetRequestPreparationProvenance, keys.PhonePasswordResetRequestSuppression = true, true
	c, err := NewCoordinatorWithRequestKeys(pool, registry, CoordinatorConfig{IssuanceWithoutPrivacy: true, MaximumDuration: 4 * time.Second, LeaseDuration: time.Second,
		CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}}, keys)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// installPhoneSuppressionHistory applies provenance, cutoff and, when
// migrated, the suppression expansion.
func installPhoneSuppressionHistory(t *testing.T, ctx context.Context, pool *database.Pool, migrated bool) {
	t.Helper()
	provenance := PhonePasswordResetRequestPreparationProvenanceMigrationSource{Version: 16, ValidationVersion: 17}
	cutoff := PhonePasswordResetRequestPreparationProvenanceCutoffMigrationSource{Base: provenance, Version: 18}
	history, err := cutoff.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	installPhonePreparationProvenanceHistory(t, ctx, pool, history)
	if !migrated {
		return
	}
	history, err = (PhonePasswordResetRequestSuppressionMigrationSource{Base: cutoff, Version: 19, ValidationVersion: 20, IndexVersion: 21}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range history[len(history)-3:] {
		if err := installPhoneSuppressionStep(t, ctx, pool, step); err != nil {
			t.Fatal(step.Name(), err)
		}
	}
}

func TestPhonePasswordResetRequestSuppressionWriter(t *testing.T) {
	ctx, pool := phonePreparationProvenanceDatabase(t)
	installPhoneSuppressionHistory(t, ctx, pool, true)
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
	var next PhonePasswordResetRequestPreparationOutcome
	calls := 0
	owner := &phoneSuppressionParticipant{outcome: func(context.Context, RequestKeyPreparationBinding, identity.RequestIntent) ([]byte, PhonePasswordResetRequestPreparationOutcome, error) {
		calls++
		return []byte{byte(calls)}, next, nil
	}}
	c := phoneSuppressionCoordinator(t, pool, owner)
	if err := c.CheckPhonePasswordResetRequestSuppressionStorage(ctx); err != nil {
		t.Fatal("migrated storage refused", err)
	}
	stored := func(id identity.CommandID) (subject *string, marker *bool) {
		t.Helper()
		if err := pool.Raw().QueryRow(ctx, `SELECT phone_reset_request_preparation_subject_id,`+phoneResetRequestSuppressedColumn+` FROM identity.request_key_mappings
 WHERE command_id=decode(translate($1,'-_','+/')||'==','base64')`, string(id)).Scan(&subject, &marker); err != nil {
			t.Fatal(err)
		}
		return subject, marker
	}
	// A suppressed outcome allocates a marked, subjectless mapping, and the
	// same key replays it without preparing again.
	next = PhonePasswordResetRequestPreparationOutcome{Suppressed: true}
	suppressed, wire, err := c.ResolvePreparedRequestKey(ctx, scope, key("suppressed"), intent, requestKeyCaller(scope), phoneResetRequestInputRegistration, owner)
	if err != nil {
		t.Fatal("suppressed allocation", err)
	}
	if subject, marker := stored(suppressed.Admission.CommandID); subject != nil || marker == nil || !*marker {
		t.Fatal("suppressed mapping lost its marker or invented a subject")
	}
	before := calls
	replay, again, err := c.ResolvePreparedRequestKey(ctx, scope, key("suppressed"), intent, requestKeyCaller(scope), phoneResetRequestInputRegistration, owner)
	if err != nil || replay != suppressed || !bytes.Equal(again, wire) || calls != before {
		t.Fatal("suppressed replay changed or prepared again", err)
	}
	// A subject outcome allocates an unmarked mapping with its subject.
	next = PhonePasswordResetRequestPreparationOutcome{Subject: "recipient-a"}
	known, _, err := c.ResolvePreparedRequestKey(ctx, scope, key("known"), intent, requestKeyCaller(scope), phoneResetRequestInputRegistration, owner)
	if err != nil {
		t.Fatal("subject allocation", err)
	}
	if subject, marker := stored(known.Admission.CommandID); subject == nil || *subject != "recipient-a" || marker != nil {
		t.Fatal("registered mapping was marked or lost its subject")
	}
	// An invalid outcome retains nothing.
	var count int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.request_key_mappings`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	for name, outcome := range map[string]PhonePasswordResetRequestPreparationOutcome{
		"both":    {Subject: "recipient-a", Suppressed: true},
		"neither": {},
	} {
		next = outcome
		if binding, escaped, err := c.ResolvePreparedRequestKey(ctx, scope, key("invalid-"+name), intent, requestKeyCaller(scope), phoneResetRequestInputRegistration, owner); err == nil || binding != (RequestKeyPreparationBinding{}) || escaped != nil {
			t.Fatal("invalid outcome allocated", name, err)
		}
	}
	var after int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.request_key_mappings`).Scan(&after); err != nil || after != count {
		t.Fatal("invalid outcome retained a mapping", err)
	}
}

// The opt-in against an unmigrated schema refuses at startup and fails
// closed per request without retaining a mapping.
func TestPhonePasswordResetRequestSuppressionUnmigrated(t *testing.T) {
	ctx, pool := phonePreparationProvenanceDatabase(t)
	installPhoneSuppressionHistory(t, ctx, pool, false)
	owner := &phoneSuppressionParticipant{outcome: func(context.Context, RequestKeyPreparationBinding, identity.RequestIntent) ([]byte, PhonePasswordResetRequestPreparationOutcome, error) {
		return []byte{1}, PhonePasswordResetRequestPreparationOutcome{Suppressed: true}, nil
	}}
	c := phoneSuppressionCoordinator(t, pool, owner)
	if err := c.CheckPhonePasswordResetRequestSuppressionStorage(ctx); err == nil {
		t.Fatal("unmigrated storage passed the startup check")
	}
	scope := RequestKeyScope{TenantID: "phone-tenant", ActorID: "initiating-service-not-recipient", ActorKind: authorization.SubjectServiceAccount, Method: "POST", RouteID: phoneResetRequestOutputPurpose}
	intent, _ := identity.NewRequestIntent(nil)
	key, _ := identity.NewIdempotencyKey([]byte("unmigrated"))
	if binding, escaped, err := c.ResolvePreparedRequestKey(ctx, scope, key, intent, requestKeyCaller(scope), phoneResetRequestInputRegistration, owner); err == nil || binding != (RequestKeyPreparationBinding{}) || escaped != nil {
		t.Fatal("unmigrated suppression allocated", err)
	}
	var count int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.request_key_mappings`).Scan(&count); err != nil || count != 0 {
		t.Fatal("unmigrated suppression retained a mapping", err)
	}
}

// With the expansion applied but its validation not yet run, the startup
// check refuses: the shape constraint is not yet validated.
func TestPhonePasswordResetRequestSuppressionPartialStorage(t *testing.T) {
	ctx, pool := phonePreparationProvenanceDatabase(t)
	installPhoneSuppressionHistory(t, ctx, pool, false)
	cutoff := PhonePasswordResetRequestPreparationProvenanceCutoffMigrationSource{Base: PhonePasswordResetRequestPreparationProvenanceMigrationSource{Version: 16, ValidationVersion: 17}, Version: 18}
	history, err := (PhonePasswordResetRequestSuppressionMigrationSource{Base: cutoff, Version: 19, ValidationVersion: 20, IndexVersion: 21}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := installPhoneSuppressionStep(t, ctx, pool, history[len(history)-3]); err != nil {
		t.Fatal(err)
	}
	owner := &phoneSuppressionParticipant{}
	c := phoneSuppressionCoordinator(t, pool, owner)
	if err := c.CheckPhonePasswordResetRequestSuppressionStorage(ctx); !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("partially migrated storage passed the startup check", err)
	}
	if err := installPhoneSuppressionStep(t, ctx, pool, history[len(history)-2]); err != nil {
		t.Fatal(err)
	}
	if err := c.CheckPhonePasswordResetRequestSuppressionStorage(ctx); err != nil {
		t.Fatal("validated storage refused", err)
	}
	// A drifted guard body is refused by definition, not accepted by name.
	if _, err := pool.Raw().Exec(ctx, `CREATE OR REPLACE FUNCTION identity.guard_phone_reset_request_preparation_suppressed() RETURNS trigger
 LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $$ BEGIN RETURN NEW; END; $$`); err != nil {
		t.Fatal(err)
	}
	if err := c.CheckPhonePasswordResetRequestSuppressionStorage(ctx); !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("drifted guard passed the startup check", err)
	}
}
