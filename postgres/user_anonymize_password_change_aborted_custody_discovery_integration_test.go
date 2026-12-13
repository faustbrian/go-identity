//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"slices"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

func TestPasswordChangeAbortedCustodyDiscoveryNativePagesAndExactErasure(t *testing.T) {
	d := passwordChangeAbortedDiscoveryNativeDatabase(t, 19, 16, nil)
	f := d.fixture
	before := f.snapshot(t, f.pool.Raw())
	tx := f.begin(t)
	first, err := f.coordinator.ListUserAnonymizePasswordChangeAbortedCustodyCandidates(f.ctx, tx, f.scope, f.selection, d.after, 16, d.owner)
	if err != nil || len(first.Originals) != 0 || !first.More || first.Held || first.NextAfter != d.originals[15] || len(d.owner.seen) != 0 {
		t.Fatal("bounded skipped page disclosed candidates or authenticated lookahead", first, err)
	}
	second, err := f.coordinator.ListUserAnonymizePasswordChangeAbortedCustodyCandidates(f.ctx, tx, f.scope, f.selection, first.NextAfter, 2, d.owner)
	if err != nil || !slices.Equal(second.Originals, d.originals[16:18]) || !second.More || second.NextAfter != d.originals[17] || !slices.Equal(d.owner.seen, d.originals[16:18]) {
		t.Fatal("continuation omitted exact original candidates or opened lookahead", second, err)
	}
	last, err := f.coordinator.ListUserAnonymizePasswordChangeAbortedCustodyCandidates(f.ctx, tx, f.scope, f.selection, second.NextAfter, 2, d.owner)
	if err != nil || !slices.Equal(last.Originals, d.originals[18:]) || last.More || last.Held || last.NextAfter != "" {
		t.Fatal("bounded candidate tail failed", last, err)
	}
	if f.snapshot(t, tx) != before {
		t.Fatal("discovery changed original custody or pending admission")
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	if f.snapshot(t, f.pool.Raw()) != before {
		t.Fatal("discovery committed an effect")
	}
	// Candidates are hints, not authority. Only the published exact eraser,
	// with its original claim-before-root lock order in a new transaction, acts.
	target := f
	target.original = d.originals[16]
	target.key, _ = base64.RawURLEncoding.Strict().DecodeString(string(target.original))
	preserved := passwordChangeAbortedCustodyPreserved(t, target, f.pool.Raw())
	erase := f.begin(t)
	got, err := f.coordinator.StageUserAnonymizePasswordChangeAbortedCustodyErasure(f.ctx, erase, f.scope, f.selection, target.original, d.owner)
	if err != nil || got != UserAnonymizePasswordChangeAbortedCustodyErasureStaged {
		t.Fatal("separate exact eraser refused authenticated original", got, err)
	}
	if err := erase.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	passwordChangeAbortedCustodyAssertStaged(t, target, f.pool.Raw())
	if passwordChangeAbortedCustodyPreserved(t, target, f.pool.Raw()) != preserved {
		t.Fatal("exact erasure changed original receipt, claim, declaration or unrelated custody")
	}
	refresh := f.begin(t)
	remaining, err := f.coordinator.ListUserAnonymizePasswordChangeAbortedCustodyCandidates(f.ctx, refresh, f.scope, f.selection, d.originals[15], 16, d.owner)
	if err != nil || !slices.Equal(remaining.Originals, d.originals[17:]) || remaining.More || remaining.Held {
		t.Fatal("disposed negative custody remained discoverable", remaining, err)
	}
}

func TestPasswordChangeAbortedCustodyDiscoveryNativeHoldAdmissionAndStorage(t *testing.T) {
	d := passwordChangeAbortedDiscoveryNativeDatabase(t, 1, 0, nil)
	f := d.fixture
	t.Run("unregistered-owner", func(t *testing.T) {
		tx := f.begin(t)
		reads := 0
		got, err := f.coordinator.ListUserAnonymizePasswordChangeAbortedCustodyCandidates(f.ctx, passwordChangeAbortedDiscoveryTracingTx{Tx: tx, reads: &reads}, f.scope, f.selection, d.after, 1, f.owner)
		assertPasswordChangeAbortedDiscoveryUnknown(t, got, err)
		if reads != 0 || f.owner.calls != 0 {
			t.Fatal("unregistered input owner reached custody")
		}
	})
	for _, variant := range []struct {
		name   string
		change func(*UserAnonymizeCascadeScope, *UserAnonymizeConsumerSelection)
	}{
		{"foreign-user", func(s *UserAnonymizeCascadeScope, _ *UserAnonymizeConsumerSelection) {
			s.UserID = "other-discovery-user"
		}},
		{"foreign-tenant", func(s *UserAnonymizeCascadeScope, _ *UserAnonymizeConsumerSelection) {
			s.TenantID = "other-discovery-tenant"
		}},
		{"stale-generation", func(s *UserAnonymizeCascadeScope, _ *UserAnonymizeConsumerSelection) { s.Generation++ }},
		{"different-contract", func(_ *UserAnonymizeCascadeScope, s *UserAnonymizeConsumerSelection) { s.Contract.Version++ }},
	} {
		t.Run(variant.name, func(t *testing.T) {
			tx := f.begin(t)
			before := f.snapshot(t, tx)
			scope, selection := f.scope, f.selection
			variant.change(&scope, &selection)
			got, err := f.coordinator.ListUserAnonymizePasswordChangeAbortedCustodyCandidates(f.ctx, tx, scope, selection, d.after, 1, d.owner)
			assertPasswordChangeAbortedDiscoveryUnknown(t, got, err)
			if len(d.owner.seen) != 0 || f.snapshot(t, tx) != before {
				t.Fatal("foreign admission inspected input or changed custody")
			}
		})
	}
	t.Run("hold-before-storage-and-material", func(t *testing.T) {
		tx := f.begin(t)
		if _, err := tx.Exec(f.ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=2,privacy_epoch=privacy_epoch+1
 WHERE tenant_id=$1 AND user_id=$2; DROP INDEX identity.request_key_mappings_password_change_live_input`, pgx.QueryExecModeSimpleProtocol, string(f.scope.TenantID), string(f.scope.UserID)); err != nil {
			t.Fatal(err)
		}
		before := f.snapshot(t, tx)
		reads := 0
		got, err := f.coordinator.ListUserAnonymizePasswordChangeAbortedCustodyCandidates(f.ctx, passwordChangeAbortedDiscoveryTracingTx{Tx: tx, reads: &reads}, f.scope, f.selection, d.after, 1, d.owner)
		if err != nil || !got.Held || got.More || got.NextAfter != "" || len(got.Originals) != 0 || reads != 0 || len(d.owner.seen) != 0 || f.snapshot(t, tx) != before {
			t.Fatal("hold exposed a cursor or inspected material", got, err)
		}
		if err := tx.Rollback(f.ctx); err != nil {
			t.Fatal(err)
		}
	})
	for _, statement := range []string{
		"DROP INDEX identity.request_key_mappings_password_change_live_input",
		"ALTER TABLE identity.request_key_mappings DISABLE TRIGGER request_key_mapping_password_change_guard",
		"ALTER TABLE identity.commands DISABLE TRIGGER password_change_aborted_custody_requires_erasure",
	} {
		t.Run(statement, func(t *testing.T) {
			tx := f.begin(t)
			if _, err := tx.Exec(f.ctx, statement); err != nil {
				t.Fatal(err)
			}
			reads := 0
			got, err := f.coordinator.ListUserAnonymizePasswordChangeAbortedCustodyCandidates(f.ctx, passwordChangeAbortedDiscoveryTracingTx{Tx: tx, reads: &reads}, f.scope, f.selection, d.after, 1, d.owner)
			assertPasswordChangeAbortedDiscoveryUnknown(t, got, err)
			if reads != 0 || len(d.owner.seen) != 0 {
				t.Fatal("missing readiness reached original material")
			}
			if err := tx.Rollback(f.ctx); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestPasswordChangeAbortedCustodyDiscoveryNativeDoesNotLockOriginalsAfterRoot(t *testing.T) {
	d := passwordChangeAbortedDiscoveryNativeDatabase(t, 1, 0, nil)
	f := d.fixture
	key, err := base64.RawURLEncoding.Strict().DecodeString(string(d.originals[0]))
	if err != nil {
		t.Fatal(err)
	}
	locked := f.begin(t)
	if _, err := locked.Exec(f.ctx, `SELECT command_id FROM identity.identity_command_id_claims WHERE command_id=$1 FOR UPDATE;
 SELECT command_id FROM identity.commands WHERE tenant_id=$2 AND purpose='identity.password.change' AND command_id=$1 FOR UPDATE`, pgx.QueryExecModeSimpleProtocol, key, string(f.scope.TenantID)); err != nil {
		t.Fatal("lock exact original claim and journal independently of root", err)
	}
	discover := f.begin(t)
	got, err := f.coordinator.ListUserAnonymizePasswordChangeAbortedCustodyCandidates(f.ctx, discover, f.scope, f.selection, d.after, 1, d.owner)
	if err != nil || !slices.Equal(got.Originals, d.originals) || got.More || got.Held {
		t.Fatal("root-held discovery waited for or adopted an original row lock", got, err)
	}
}

func TestPasswordChangeAbortedCustodyDiscoveryNativePartitions(t *testing.T) {
	for _, mode := range []string{"pending", "committed", "malformed-receipt", "foreign-claim", "foreign-subject", "unavailable-input", "other-input"} {
		t.Run(mode, func(t *testing.T) {
			d := passwordChangeAbortedDiscoveryNativeDatabase(t, 2, 0, func(o *commandObservation, index int) {
				if index != 1 {
					return
				}
				switch mode {
				case "pending":
					o.state, o.class, o.resultVersion, o.result = new("pending"), nil, nil, nil
				case "committed":
					o.state, o.class = new("committed"), new("committed")
				case "malformed-receipt":
					o.result = []byte(`{}`)
				case "foreign-claim":
					o.tenant = "foreign-claim-tenant"
				case "foreign-subject":
					binding, feature, err := decodeObservedScope(o.scope)
					if err != nil {
						t.Fatal(err)
					}
					binding.UserID, binding.ActorID = "foreign-subject", "foreign-subject"
					o.scope = commandSafeFields(binding, feature)
				}
			})
			f := d.fixture
			if mode == "unavailable-input" {
				d.owner.unavailable = d.originals[1]
			}
			if mode == "other-input" {
				d.owner.other = d.originals[1]
			}
			tx := f.begin(t)
			before := f.snapshot(t, tx)
			reads := 0
			traced := passwordChangeAbortedDiscoveryTracingTx{Tx: tx, reads: &reads, projectionTest: t}
			got, err := f.coordinator.ListUserAnonymizePasswordChangeAbortedCustodyCandidates(f.ctx, traced, f.scope, f.selection, d.after, 16, d.owner)
			if mode == "pending" || mode == "committed" {
				if err != nil || !slices.Equal(got.Originals, d.originals[:1]) || got.More || got.Held || !slices.Equal(d.owner.seen, d.originals[:1]) {
					t.Fatal("ineligible native journal opened input or entered candidates", got, err)
				}
			} else {
				assertPasswordChangeAbortedDiscoveryUnknown(t, got, err)
				if !errors.As(err, new(identity.UnavailableError)) {
					t.Fatal("ambiguous custody lost unavailable classification", err)
				}
			}
			if f.snapshot(t, tx) != before {
				t.Fatal("partition observation changed custody")
			}
		})
	}
}

func passwordChangeAbortedDiscoveryNativeDatabase(t *testing.T, count, skipped int, change func(*commandObservation, int)) passwordChangeDiscoveryNativeFixture {
	t.Helper()
	d := passwordChangeDiscoveryNativeDatabase(t, count, skipped, nil)
	f := d.fixture
	installUnlinkPreparationHistory(t, f.ctx, f.pool, passwordChangeAbortedCustodyNativeHistory(t, false))
	for index := skipped; index < count; index++ {
		original := d.originals[index]
		key, err := base64.RawURLEncoding.Strict().DecodeString(string(original))
		if err != nil {
			t.Fatal(err)
		}
		o := passwordChangeAbortedCustodyObservationFor(t, f.scope, original)
		if change != nil {
			change(&o, index)
		}
		if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES($1,$2,'identity.password.change',$3,$4,$5);
 INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,
 result_version,terminal_class,result,terminal_at,preparation_profile,preparation_started_generation,preparation_ciphertext_generation,preparation_ciphertext,preparation_declaration)
 VALUES($1,$6,'identity.password.change',$7,1,1,$1,now(),now(),now(),now(),
 $8,$9,$10,CASE WHEN $7='pending' THEN NULL ELSE now() END,4,1,1,$11,$12)`, pgx.QueryExecModeSimpleProtocol,
			key, o.tenant, o.fingerprint, o.fingerprintKeyVersion, o.scope, o.tenant, *o.state,
			o.resultVersion, o.class, o.result, []byte("opaque original generated password output"), o.declaration); err != nil {
			t.Fatal("seed retained original native custody", err)
		}
	}
	return d
}

func assertPasswordChangeAbortedDiscoveryUnknown(t *testing.T, got UserAnonymizePasswordChangeAbortedCustodyCandidates, err error) {
	t.Helper()
	if err == nil || len(got.Originals) != 0 || got.NextAfter != "" || got.More || got.Held {
		t.Fatal("unknown native custody disclosed a partial page", got, err)
	}
}

type passwordChangeAbortedDiscoveryTracingTx struct {
	pgx.Tx
	reads          *int
	projectionTest *testing.T
}

func (tx passwordChangeAbortedDiscoveryTracingTx) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	if sql == listPasswordChangeAbortedCustodyCandidatesSQL {
		*tx.reads++
		rows, err := tx.Tx.Query(ctx, sql, args...)
		if err != nil || tx.projectionTest == nil {
			return rows, err
		}
		return passwordChangeAbortedDiscoveryProjectionRows{Rows: rows, t: tx.projectionTest}, nil
	}
	return tx.Tx.Query(ctx, sql, args...)
}

type passwordChangeAbortedDiscoveryProjectionRows struct {
	pgx.Rows
	t *testing.T
}

func (rows passwordChangeAbortedDiscoveryProjectionRows) Scan(dest ...any) error {
	values, err := rows.Rows.Values()
	if err != nil {
		return err
	}
	if !values[3].(bool) {
		for _, column := range []int{9, 12, 21, 24} {
			if values[column] != nil {
				rows.t.Fatal("ineligible native row projected sealed input, claim scope, receipt or declaration")
			}
		}
	}
	return rows.Rows.Scan(dest...)
}
