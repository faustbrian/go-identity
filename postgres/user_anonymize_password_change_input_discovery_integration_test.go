//go:build integration

package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"slices"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// The opaque owner witnesses native kernel custody. Real Password envelope
// authentication and public composition are covered by the Reference fixture.
func TestUserAnonymizePasswordChangeUnclaimedInputDiscoveryNativePages(t *testing.T) {
	d := passwordChangeDiscoveryNativeDatabase(t, 19, 16, nil)
	f := d.fixture
	before := f.snapshot(t, f.pool.Raw())
	tx := f.begin(t)
	first, err := f.coordinator.ListUserAnonymizePasswordChangeUnclaimedInputCandidates(f.ctx, tx, f.scope, f.selection, d.after, 16, d.owner)
	if err != nil || len(first.Originals) != 0 || !first.More || first.Held || first.NextAfter != d.originals[15] || len(d.owner.seen) != 0 {
		t.Fatal("dense claimed raw page was filtered before its native bound", first, err)
	}
	second, err := f.coordinator.ListUserAnonymizePasswordChangeUnclaimedInputCandidates(f.ctx, tx, f.scope, f.selection, first.NextAfter, 2, d.owner)
	if err != nil || !slices.Equal(second.Originals, d.originals[16:18]) || !second.More || second.Held || second.NextAfter != d.originals[17] || !slices.Equal(d.owner.seen, d.originals[16:18]) {
		t.Fatal("continuation skipped a later candidate or authenticated lookahead", second, err)
	}
	last, err := f.coordinator.ListUserAnonymizePasswordChangeUnclaimedInputCandidates(f.ctx, tx, f.scope, f.selection, second.NextAfter, 2, d.owner)
	if err != nil || !slices.Equal(last.Originals, d.originals[18:]) || last.More || last.Held || last.NextAfter != "" {
		t.Fatal("last raw page did not exhaust the bounded discovery", last, err)
	}
	if f.snapshot(t, tx) != before {
		t.Fatal("discovery changed original claims, retained input, journal or pending admission")
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal("read-only discovery left deferred mutation", err)
	}
	if f.snapshot(t, f.pool.Raw()) != before {
		t.Fatal("committing discovery changed native custody")
	}

	// An exhausted hint is not family clearance: these retained inputs still
	// make the committed-input observer report remaining or unknown, not clear.
	observe := f.begin(t)
	if got, err := ObserveUserAnonymizePasswordChangeInput(f.ctx, observe, f.scope, f.selection); got == UserAnonymizePasswordChangeInputObservationClear || got == UserAnonymizePasswordChangeInputObservationHeld {
		t.Fatal("discovery exhaustion became retained-input clearance", got, err)
	}
}

func TestUserAnonymizePasswordChangeUnclaimedInputDiscoveryNativeScopeAndOwner(t *testing.T) {
	d := passwordChangeDiscoveryNativeDatabase(t, 3, 0, func(f unclaimedPasswordChangeRetirementNativeFixture, keys [][]byte) {
		// These mappings are inserted before the exact creation fence exists;
		// each retains the same native request shape but a different scope.
		insertPasswordChangeDiscoveryMapping(t, f, passwordChangeDiscoveryNextKey(keys[2]), "discovery-foreign-tenant", string(f.scope.UserID), false)
		insertPasswordChangeDiscoveryMapping(t, f, passwordChangeDiscoveryNextKey(passwordChangeDiscoveryNextKey(keys[2])), string(f.scope.TenantID), "discovery-other-user", false)
	})
	f := d.fixture
	before := f.snapshot(t, f.pool.Raw())
	tx := f.begin(t)
	got, err := f.coordinator.ListUserAnonymizePasswordChangeUnclaimedInputCandidates(f.ctx, tx, f.scope, f.selection, d.after, 16, d.owner)
	if err != nil || !slices.Equal(got.Originals, d.originals) || got.More || got.Held || got.NextAfter != "" || !slices.Equal(d.owner.seen, d.originals) {
		t.Fatal("foreign tenant or actor entered the authenticated native page", got, err)
	}
	d.owner.seen = nil
	replay, err := f.coordinator.ListUserAnonymizePasswordChangeUnclaimedInputCandidates(f.ctx, tx, f.scope, f.selection, d.after, 16, d.owner)
	if err != nil || !slices.Equal(replay.Originals, got.Originals) || replay.More != got.More || replay.NextAfter != got.NextAfter || f.snapshot(t, tx) != before {
		t.Fatal("same-admission discovery replay changed its candidates or native custody", replay, err)
	}
	if err := tx.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}

	for _, variant := range []struct {
		name   string
		change func(*UserAnonymizeCascadeScope, *UserAnonymizeConsumerSelection)
	}{
		{"foreign-user", func(s *UserAnonymizeCascadeScope, _ *UserAnonymizeConsumerSelection) {
			s.UserID = "discovery-other-user"
		}},
		{"foreign-tenant", func(s *UserAnonymizeCascadeScope, _ *UserAnonymizeConsumerSelection) {
			s.TenantID = "discovery-foreign-tenant"
		}},
		{"stale-generation", func(s *UserAnonymizeCascadeScope, _ *UserAnonymizeConsumerSelection) { s.Generation++ }},
		{"different-contract", func(_ *UserAnonymizeCascadeScope, s *UserAnonymizeConsumerSelection) { s.Contract.Version++ }},
	} {
		t.Run(variant.name, func(t *testing.T) {
			scope, selection := f.scope, f.selection
			variant.change(&scope, &selection)
			tx := f.begin(t)
			d.owner.seen = nil
			got, err := f.coordinator.ListUserAnonymizePasswordChangeUnclaimedInputCandidates(f.ctx, tx, scope, selection, d.after, 16, d.owner)
			assertPasswordChangeDiscoveryUnknown(t, got, err)
			if len(d.owner.seen) != 0 || f.snapshot(t, tx) != before {
				t.Fatal("foreign admission inspected input or changed custody")
			}
		})
	}

	t.Run("unregistered-owner", func(t *testing.T) {
		tx := f.begin(t)
		wrong := &passwordChangeDiscoveryNativeOwner{unclaimedPasswordChangeRetirementNativeOwner: *f.owner, bindings: d.owner.bindings}
		got, err := f.coordinator.ListUserAnonymizePasswordChangeUnclaimedInputCandidates(f.ctx, tx, f.scope, f.selection, d.after, 16, wrong)
		assertPasswordChangeDiscoveryUnknown(t, got, err)
		if len(wrong.seen) != 0 || f.snapshot(t, tx) != before {
			t.Fatal("unregistered owner authenticated input or changed custody")
		}
	})
	t.Run("authenticated-subject-mismatch-withholds-page", func(t *testing.T) {
		tx := f.begin(t)
		d.owner.other = d.originals[1]
		defer func() { d.owner.other = "" }()
		got, err := f.coordinator.ListUserAnonymizePasswordChangeUnclaimedInputCandidates(f.ctx, tx, f.scope, f.selection, d.after, 16, d.owner)
		assertPasswordChangeDiscoveryUnknown(t, got, err)
		if !errors.As(err, new(identity.UnavailableError)) || f.snapshot(t, tx) != before {
			t.Fatal("native actor and authenticated subject mismatch became a successful page", err)
		}
	})
}

func TestUserAnonymizePasswordChangeUnclaimedInputDiscoveryNativeAmbiguousClaim(t *testing.T) {
	d := passwordChangeDiscoveryNativeDatabase(t, 2, 0, func(f unclaimedPasswordChangeRetirementNativeFixture, keys [][]byte) {
		if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT command_id,'discovery-foreign-claim',route_id,fingerprint,fingerprint_key_version,safe_fields FROM identity.request_key_mappings WHERE command_id=$1`, keys[1]); err != nil {
			t.Fatal("seed independently owned global claim", err)
		}
	})
	f := d.fixture
	tx := f.begin(t)
	before := f.snapshot(t, tx)
	got, err := f.coordinator.ListUserAnonymizePasswordChangeUnclaimedInputCandidates(f.ctx, tx, f.scope, f.selection, d.after, 16, d.owner)
	assertPasswordChangeDiscoveryUnknown(t, got, err)
	if !errors.As(err, new(identity.UnavailableError)) || f.snapshot(t, tx) != before {
		t.Fatal("foreign global command custody became a benign skipped row or changed state", err)
	}
}

func TestUserAnonymizePasswordChangeUnclaimedInputDiscoveryNativeHoldAndUnknown(t *testing.T) {
	d := passwordChangeDiscoveryNativeDatabase(t, 2, 0, nil)
	f := d.fixture
	t.Run("hold-before-storage-and-input", func(t *testing.T) {
		tx := f.begin(t)
		if _, err := tx.Exec(f.ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=2,privacy_epoch=privacy_epoch+1
 WHERE tenant_id=$1 AND user_id=$2; DROP INDEX identity.request_key_mappings_password_change_live_input`, pgx.QueryExecModeSimpleProtocol, string(f.scope.TenantID), string(f.scope.UserID)); err != nil {
			t.Fatal(err)
		}
		before := f.snapshot(t, tx)
		reads := 0
		traced := passwordChangeDiscoveryTracingTx{Tx: tx, dataReads: &reads}
		got, err := f.coordinator.ListUserAnonymizePasswordChangeUnclaimedInputCandidates(f.ctx, traced, f.scope, f.selection, d.after, 16, d.owner)
		if err != nil || !got.Held || got.More || got.NextAfter != "" || len(got.Originals) != 0 || reads != 0 || len(d.owner.seen) != 0 || f.snapshot(t, tx) != before {
			t.Fatal("current hold inspected catalog/input or disclosed a discovery page", got, err)
		}
		if err := tx.Rollback(f.ctx); err != nil {
			t.Fatal(err)
		}
	})
	for _, storage := range []struct{ name, statement string }{
		{"live-input-index", "DROP INDEX identity.request_key_mappings_password_change_live_input"},
		{"global-mapping-key", "ALTER TABLE identity.request_key_mappings DROP CONSTRAINT request_key_mappings_command_id_key"},
		{"creation-fence", "ALTER TABLE identity.request_key_mappings DISABLE TRIGGER request_key_mapping_password_change_input_admission"},
		{"retirement-guard", "ALTER TABLE identity.request_key_mappings DISABLE TRIGGER request_key_mapping_password_change_guard"},
	} {
		t.Run("missing-readiness/"+storage.name, func(t *testing.T) {
			tx := f.begin(t)
			if _, err := tx.Exec(f.ctx, storage.statement); err != nil {
				t.Fatal(err)
			}
			before := f.snapshot(t, tx)
			reads := 0
			d.owner.seen = nil
			got, err := f.coordinator.ListUserAnonymizePasswordChangeUnclaimedInputCandidates(f.ctx, passwordChangeDiscoveryTracingTx{Tx: tx, dataReads: &reads}, f.scope, f.selection, d.after, 16, d.owner)
			assertPasswordChangeDiscoveryUnknown(t, got, err)
			if reads != 0 || len(d.owner.seen) != 0 || f.snapshot(t, tx) != before {
				t.Fatal("missing exact readiness opened input or changed native custody")
			}
			if err := tx.Rollback(f.ctx); err != nil {
				t.Fatal(err)
			}
		})
	}
	t.Run("second-authentication-failure-withholds-whole-page", func(t *testing.T) {
		tx := f.begin(t)
		before := f.snapshot(t, tx)
		d.owner.seen = nil
		d.owner.unavailable = d.originals[1]
		defer func() { d.owner.unavailable = "" }()
		got, err := f.coordinator.ListUserAnonymizePasswordChangeUnclaimedInputCandidates(f.ctx, tx, f.scope, f.selection, d.after, 16, d.owner)
		assertPasswordChangeDiscoveryUnknown(t, got, err)
		if !errors.As(err, new(identity.UnavailableError)) || !slices.Equal(d.owner.seen, d.originals) || f.snapshot(t, tx) != before {
			t.Fatal("malformed or unavailable later input leaked a partial page or changed custody", err)
		}
	})
}

func TestUserAnonymizePasswordChangeUnclaimedInputDiscoveryNativeClaimRace(t *testing.T) {
	d := passwordChangeDiscoveryNativeDatabase(t, 1, 0, nil)
	f := d.fixture
	discover := f.begin(t)
	got, err := f.coordinator.ListUserAnonymizePasswordChangeUnclaimedInputCandidates(f.ctx, discover, f.scope, f.selection, d.after, 1, d.owner)
	if err != nil || !slices.Equal(got.Originals, d.originals) || got.More {
		t.Fatal("discover exact pre-claim original", got, err)
	}
	if err := discover.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}

	claim := f.begin(t)
	key, _ := base64.RawURLEncoding.Strict().DecodeString(string(d.originals[0]))
	if _, err := claim.Exec(f.ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT command_id,tenant_id,route_id,fingerprint,fingerprint_key_version,safe_fields FROM identity.request_key_mappings WHERE command_id=$1`, key); err != nil {
		t.Fatal("claim discovered original through the existing global arbiter", err)
	}
	if err := claim.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	before := f.snapshot(t, f.pool.Raw())
	retire := f.begin(t)
	d.owner.seen = nil
	if staged, err := f.coordinator.StageUserAnonymizePasswordChangeUnclaimedInputRetirement(f.ctx, retire, f.scope, f.selection, d.originals[0], d.owner); staged != 0 || !errors.As(err, new(identity.ConflictError)) {
		t.Fatal("stale discovery hint bypassed exact native claim arbitration", staged, err)
	}
	if err := retire.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	if len(d.owner.seen) != 0 || f.snapshot(t, f.pool.Raw()) != before {
		t.Fatal("claim race caused retirement to inspect or alter the winning original")
	}
	refresh := f.begin(t)
	got, err = f.coordinator.ListUserAnonymizePasswordChangeUnclaimedInputCandidates(f.ctx, refresh, f.scope, f.selection, d.after, 1, d.owner)
	if err != nil || len(got.Originals) != 0 || got.More || got.Held || got.NextAfter != "" || len(d.owner.seen) != 0 || f.snapshot(t, refresh) != before {
		t.Fatal("later discovery failed to skip the winning live claim", got, err)
	}
}

type passwordChangeDiscoveryNativeOwner struct {
	unclaimedPasswordChangeRetirementNativeOwner
	bindings    map[identity.CommandID]RequestKeyPreparationBinding
	seen        []identity.CommandID
	unavailable identity.CommandID
	other       identity.CommandID
}

func (o *passwordChangeDiscoveryNativeOwner) MatchPasswordChangeRequestKeySubject(_ context.Context, binding RequestKeyPreparationBinding, input []byte, subject identity.UserID) (bool, error) {
	o.seen = append(o.seen, binding.Admission.CommandID)
	expected, exists := o.bindings[binding.Admission.CommandID]
	if !exists || binding != expected || subject != o.subject || !bytes.Equal(input, unclaimedPasswordChangeRetirementOpaqueInput) || binding.Admission.CommandID == o.unavailable {
		return false, identity.UnavailableError{}
	}
	return binding.Admission.CommandID != o.other, nil
}

type passwordChangeDiscoveryNativeFixture struct {
	fixture   unclaimedPasswordChangeRetirementNativeFixture
	owner     *passwordChangeDiscoveryNativeOwner
	after     identity.CommandID
	originals []identity.CommandID
}

func passwordChangeDiscoveryNativeDatabase(t *testing.T, count, claimed int, extra func(unclaimedPasswordChangeRetirementNativeFixture, [][]byte)) passwordChangeDiscoveryNativeFixture {
	t.Helper()
	var originals []identity.CommandID
	var after identity.CommandID
	f := unclaimedPasswordChangeRetirementNativeDatabase(t, func(f unclaimedPasswordChangeRetirementNativeFixture) {
		var last []byte
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT command_id FROM identity.request_key_mappings ORDER BY command_id DESC LIMIT 1`).Scan(&last); err != nil {
			t.Fatal(err)
		}
		after = identity.CommandID(base64.RawURLEncoding.EncodeToString(last))
		keys := make([][]byte, 0, count)
		for i := range count {
			last = passwordChangeDiscoveryNextKey(last)
			keys = append(keys, last)
			originals = append(originals, identity.CommandID(base64.RawURLEncoding.EncodeToString(last)))
			insertPasswordChangeDiscoveryMapping(t, f, last, string(f.scope.TenantID), string(f.scope.UserID), i < claimed)
		}
		if extra != nil {
			extra(f, keys)
		}
	})
	// Install the exact existing creator and live index after seeding already
	// retained inputs. The native retirement fixture owns its published history.
	tx := f.begin(t)
	if _, err := tx.Exec(f.ctx, passwordChangeInputCreationGuardSQL); err != nil {
		t.Fatal("install exact native creator fence", err)
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, passwordChangeInputObservationIndexSQL); err != nil {
		t.Fatal("install native live-input index", err)
	}
	owner := &passwordChangeDiscoveryNativeOwner{unclaimedPasswordChangeRetirementNativeOwner: *f.owner, bindings: make(map[identity.CommandID]RequestKeyPreparationBinding)}
	owner.bindings[f.original] = f.owner.expected
	for _, original := range originals {
		binding := f.owner.expected
		binding.Admission.CommandID = original
		owner.bindings[original] = binding
	}
	f.coordinator = phonePreparationCoordinator(t, f.pool, false, owner)
	return passwordChangeDiscoveryNativeFixture{fixture: f, owner: owner, after: after, originals: originals}
}

func insertPasswordChangeDiscoveryMapping(t *testing.T, f unclaimedPasswordChangeRetirementNativeFixture, key []byte, tenant, actor string, claimed bool) {
	t.Helper()
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.request_key_mappings
 (namespace,tenant_id,actor_id,actor_kind,method,route_id,key_digest,command_id,fingerprint,fingerprint_key_version,safe_fields,request_preparation_identity,request_preparation_ciphertext)
 SELECT namespace,$2,$3,actor_kind,method,route_id,$1::bytea||$1::bytea,$1,fingerprint,fingerprint_key_version,safe_fields,request_preparation_identity,request_preparation_ciphertext
 FROM identity.request_key_mappings WHERE command_id=$4`, key, tenant, actor, f.key); err != nil {
		t.Fatal("seed retained native request preparation", err)
	}
	if claimed {
		if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT command_id,tenant_id,route_id,fingerprint,fingerprint_key_version,safe_fields FROM identity.request_key_mappings WHERE command_id=$1`, key); err != nil {
			t.Fatal("seed existing live native claim", err)
		}
	}
}

func passwordChangeDiscoveryNextKey(previous []byte) []byte {
	next := bytes.Clone(previous)
	for i := len(next) - 1; i >= 0; i-- {
		next[i]++
		if next[i] != 0 {
			return next
		}
	}
	panic("native fixture command space exhausted")
}

func assertPasswordChangeDiscoveryUnknown(t *testing.T, got UserAnonymizePasswordChangeUnclaimedInputCandidates, err error) {
	t.Helper()
	if err == nil || len(got.Originals) != 0 || got.NextAfter != "" || got.More || got.Held {
		t.Fatal("unknown native custody disclosed a partial or successful discovery page", got, err)
	}
}

type passwordChangeDiscoveryTracingTx struct {
	pgx.Tx
	dataReads *int
}

func (tx passwordChangeDiscoveryTracingTx) Query(ctx context.Context, query string, args ...any) (pgx.Rows, error) {
	if query == listPasswordChangeUnclaimedInputCandidatesSQL {
		*tx.dataReads++
	}
	return tx.Tx.Query(ctx, query, args...)
}
