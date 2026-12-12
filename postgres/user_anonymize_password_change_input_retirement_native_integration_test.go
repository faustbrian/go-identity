//go:build integration

package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// The native resolver retains the original before any execution claim. Real
// PostgreSQL then owns admission, claim arbitration and both transaction
// boundaries. This opaque authenticated owner proves kernel custody only;
// Password cryptography and public consumer composition have separate fixtures.
func TestUserAnonymizePasswordChangeUnclaimedInputRetirementNativeTransaction(t *testing.T) {
	f := unclaimedPasswordChangeRetirementNativeDatabase(t, func(f unclaimedPasswordChangeRetirementNativeFixture) {
		t.Run("unvalidated-expansion-cannot-open-input", func(t *testing.T) {
			before := f.snapshot(t, f.pool.Raw())
			tx := f.begin(t)
			reads := 0
			traced := unclaimedPasswordChangeRetirementTracingTx{Tx: tx, inputReads: &reads}
			got, err := f.coordinator.StageUserAnonymizePasswordChangeUnclaimedInputRetirement(f.ctx, traced, f.scope, f.selection, f.original, f.owner)
			if got != 0 || err == nil || reads != 0 || f.owner.calls != 0 {
				t.Fatal("unvalidated history opened input or gained a disposition", got, err)
			}
			if err := tx.Rollback(f.ctx); err != nil {
				t.Fatal(err)
			}
			if f.snapshot(t, f.pool.Raw()) != before {
				t.Fatal("unvalidated history changed original custody")
			}
		})
	})
	var claimed, journal bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 EXISTS(SELECT 1 FROM identity.identity_command_id_claims WHERE command_id=$1),
 EXISTS(SELECT 1 FROM identity.commands WHERE command_id=$1)`, f.key).Scan(&claimed, &journal); err != nil || claimed || journal {
		t.Fatal("original preparation unexpectedly acquired an execution identity", err)
	}

	t.Run("current-hold-leaves-no-refusal", func(t *testing.T) {
		if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=2,privacy_epoch=3
 WHERE tenant_id=$1 AND user_id=$2`, string(f.scope.TenantID), string(f.scope.UserID)); err != nil {
			t.Fatal(err)
		}
		held := f.snapshot(t, f.pool.Raw())
		tx := f.begin(t)
		reads := 0
		traced := unclaimedPasswordChangeRetirementTracingTx{Tx: tx, inputReads: &reads}
		f.owner.calls = 0
		got, err := f.coordinator.StageUserAnonymizePasswordChangeUnclaimedInputRetirement(f.ctx, traced, f.scope, f.selection, f.original, f.owner)
		if err != nil || got != UserAnonymizePasswordChangeUnclaimedInputRetirementHeld {
			t.Fatal("current hold did not prevent native input retirement", got, err)
		}
		if err := tx.Commit(f.ctx); err != nil {
			t.Fatal("held savepoint left a deferred refusal", err)
		}
		if reads != 0 || f.owner.calls != 0 || f.snapshot(t, f.pool.Raw()) != held {
			t.Fatal("held retirement inspected input or changed retained custody")
		}
		if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=3
 WHERE tenant_id=$1 AND user_id=$2`, string(f.scope.TenantID), string(f.scope.UserID)); err != nil {
			t.Fatal(err)
		}
	})
	baseline := f.snapshot(t, f.pool.Raw())
	preserved := f.preservedCustody(t, f.pool.Raw())

	t.Run("authenticated-other-leaves-no-refusal", func(t *testing.T) {
		f.owner.matched = false
		defer func() { f.owner.matched = true }()
		tx := f.begin(t)
		got, err := f.coordinator.StageUserAnonymizePasswordChangeUnclaimedInputRetirement(f.ctx, tx, f.scope, f.selection, f.original, f.owner)
		if err != nil || got != UserAnonymizePasswordChangeUnclaimedInputRetirementOther {
			t.Fatal("authenticated other subject did not remain inert", got, err)
		}
		if err := tx.Commit(f.ctx); err != nil {
			t.Fatal("other-subject savepoint left a deferred refusal", err)
		}
		if f.snapshot(t, f.pool.Raw()) != baseline {
			t.Fatal("other-subject result retained a tombstone or changed input")
		}
	})
	t.Run("unavailable-owner-leaves-no-refusal", func(t *testing.T) {
		f.owner.failOnMatch = true
		defer func() { f.owner.failOnMatch = false }()
		tx := f.begin(t)
		got, err := f.coordinator.StageUserAnonymizePasswordChangeUnclaimedInputRetirement(f.ctx, tx, f.scope, f.selection, f.original, f.owner)
		if got != 0 || !errors.As(err, new(identity.UnavailableError)) {
			t.Fatal("unavailable authenticated input became a disposition", got, err)
		}
		if err := tx.Rollback(f.ctx); err != nil {
			t.Fatal(err)
		}
		if f.snapshot(t, f.pool.Raw()) != baseline {
			t.Fatal("failed native authentication changed retained custody")
		}
	})
	t.Run("committed-original-is-not-adopted", func(t *testing.T) {
		tx := f.begin(t)
		f.owner.calls = 0
		got, err := f.coordinator.StageUserAnonymizePasswordChangeUnclaimedInputRetirement(f.ctx, tx, f.scope, f.selection, f.committed, f.owner)
		if got != 0 || !errors.As(err, new(identity.ConflictError)) {
			t.Fatal("new retirement adopted a committed original", got, err)
		}
		if err := tx.Rollback(f.ctx); err != nil {
			t.Fatal(err)
		}
		if f.owner.calls != 0 || f.snapshot(t, f.pool.Raw()) != baseline {
			t.Fatal("committed replacement or original mapping changed")
		}
	})

	rolledBack := f.begin(t)
	if got, err := f.coordinator.StageUserAnonymizePasswordChangeUnclaimedInputRetirement(f.ctx, rolledBack, f.scope, f.selection, f.original, f.owner); err != nil || got != UserAnonymizePasswordChangeUnclaimedInputRetirementStaged {
		t.Fatal("stage exact unclaimed native input", got, err)
	}
	f.assertStaged(t, rolledBack)
	if f.preservedCustody(t, rolledBack) != preserved {
		t.Fatal("staging changed custody beyond the exact original disposition")
	}
	if err := rolledBack.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	if f.snapshot(t, f.pool.Raw()) != baseline {
		t.Fatal("outer rollback failed to restore ciphertext and the unclaimed identity")
	}

	committed := f.begin(t)
	if got, err := f.coordinator.StageUserAnonymizePasswordChangeUnclaimedInputRetirement(f.ctx, committed, f.scope, f.selection, f.original, f.owner); err != nil || got != UserAnonymizePasswordChangeUnclaimedInputRetirementStaged {
		t.Fatal("restage exact unclaimed native input", got, err)
	}
	f.assertStaged(t, committed)
	if err := committed.Commit(f.ctx); err != nil {
		t.Fatal("outer commit did not retain both exact effects", err)
	}
	retained := f.snapshot(t, f.pool.Raw())
	if f.preservedCustody(t, f.pool.Raw()) != preserved {
		t.Fatal("committed retirement changed original metadata or unrelated custody")
	}
	check := f.begin(t)
	f.assertStaged(t, check)
	if err := check.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}

	restartedOwner := &unclaimedPasswordChangeRetirementNativeOwner{expected: f.owner.expected, subject: f.scope.UserID, failOnMatch: true}
	restarted := phonePreparationCoordinator(t, f.pool, false, restartedOwner)
	retry := f.begin(t)
	if got, err := restarted.StageUserAnonymizePasswordChangeUnclaimedInputRetirement(f.ctx, retry, f.scope, f.selection, f.original, restartedOwner); err != nil || got != UserAnonymizePasswordChangeUnclaimedInputRetirementStaged {
		t.Fatal("same-admission restart did not recognize the durable retirement", got, err)
	}
	if err := retry.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	if restartedOwner.calls != 0 || f.snapshot(t, f.pool.Raw()) != retained {
		t.Fatal("restart opened erased input or changed durable custody")
	}

	// The unchanged arbiter refuses the delayed original, without a new replay
	// engine or a synthetic password execution/output for the retired command.
	originalRetry := f.begin(t)
	if got, err := lockCommandClaim(f.ctx, originalRetry, f.originalClaim(t), restarted.keys); err != nil || got != claimConflict {
		t.Fatal("existing arbiter did not permanently refuse the delayed original", got, err)
	}
	if err := originalRetry.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	binding, wire, err := restarted.ResolvePreparedRequestKey(f.ctx, f.owner.expected.Scope, f.requestKey, f.intent,
		requestKeyCaller(f.owner.expected.Scope), passwordChangeInputRegistration, restartedOwner)
	clear(wire)
	if err == nil || binding != (RequestKeyPreparationBinding{}) || len(wire) != 0 || restartedOwner.prepares != 0 {
		t.Fatal("original request-key retry regenerated erased input or regained custody", err)
	}
	immutable := f.begin(t)
	if _, err := immutable.Exec(f.ctx, `UPDATE identity.identity_command_id_claims SET password_change_preparation_retired_by=$2 WHERE command_id=$1`, f.key, bytes.Repeat([]byte{9}, 16)); err == nil {
		t.Fatal("permanent original refusal accepted reassignment")
	}
	if err := immutable.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	if f.snapshot(t, f.pool.Raw()) != retained {
		t.Fatal("rejected original execution or marker reassignment changed custody")
	}
}

func TestUserAnonymizePasswordChangeUnclaimedInputRetirementNativeClaimContention(t *testing.T) {
	for _, retirementWins := range []bool{false, true} {
		name := "original-reservation-wins"
		if retirementWins {
			name = "retirement-refusal-wins"
		}
		t.Run(name, func(t *testing.T) {
			f := unclaimedPasswordChangeRetirementNativeDatabase(t)
			winner := f.begin(t)
			request := f.originalClaim(t)
			if retirementWins {
				if got, err := f.coordinator.StageUserAnonymizePasswordChangeUnclaimedInputRetirement(f.ctx, winner, f.scope, f.selection, f.original, f.owner); err != nil || got != UserAnonymizePasswordChangeUnclaimedInputRetirementStaged {
					t.Fatal("stage winning retirement", got, err)
				}
				f.assertStaged(t, winner)
			} else {
				if got, err := lockCommandClaim(f.ctx, winner, request, f.coordinator.keys); err != nil || got != claimNew {
					t.Fatal("original did not arbitrate its native identity", got, err)
				}
				if got, err := reserveJournal(f.ctx, winner, request, claimNew, [16]byte{1}, time.Minute); err != nil || got.disposition != journalOwned {
					t.Fatal("original did not reserve its native pending journal", err)
				}
			}
			winningCustody := f.snapshot(t, winner)
			f.owner.calls = 0
			contender := f.begin(t)
			call, cancel := context.WithTimeout(f.ctx, 4*time.Second)
			defer cancel()
			type outcome struct {
				retirement    UserAnonymizePasswordChangeUnclaimedInputRetirement
				claim         claimDisposition
				err, rollback error
			}
			finished := make(chan outcome, 1)
			joined := false
			defer func() {
				_ = rollbackPreparation(winner)
				cancel()
				if !joined {
					<-finished
				}
			}()
			inputReads := 0
			traced := unclaimedPasswordChangeRetirementTracingTx{Tx: contender, inputReads: &inputReads}
			go func() {
				var out outcome
				if retirementWins {
					out.claim, out.err = lockCommandClaim(call, contender, request, f.coordinator.keys)
				} else {
					out.retirement, out.err = f.coordinator.StageUserAnonymizePasswordChangeUnclaimedInputRetirement(call, traced, f.scope, f.selection, f.original, f.owner)
				}
				out.rollback = rollbackPreparation(contender)
				finished <- out
			}()
			waitPhonePreparationRootLock(t, f.ctx, f.pool, contender.Conn().PgConn().PID())
			var exactBlocker bool
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT $1::integer=ANY(pg_catalog.pg_blocking_pids($2::integer))`,
				int32(winner.Conn().PgConn().PID()), int32(contender.Conn().PgConn().PID())).Scan(&exactBlocker); err != nil || !exactBlocker {
				t.Fatal("native contender did not block on the exact winner", err)
			}
			if err := winner.Commit(f.ctx); err != nil {
				t.Fatal("commit winning native arbitration", err)
			}
			got := <-finished
			joined = true
			if got.rollback != nil {
				t.Fatal("close losing native transaction", got.rollback)
			}
			if retirementWins {
				if got.err != nil || got.claim != claimConflict {
					t.Fatal("native original did not observe permanent refusal", got.claim, got.err)
				}
				check := f.begin(t)
				f.assertStaged(t, check)
				if err := check.Rollback(f.ctx); err != nil {
					t.Fatal(err)
				}
			} else {
				if got.retirement != 0 || !errors.As(got.err, new(identity.ConflictError)) || inputReads != 0 || f.owner.calls != 0 {
					t.Fatal("losing retirement adopted or inspected an arbitrated original", got.retirement, got.err)
				}
				var input, erased, marker []byte
				var retired bool
				var state string
				if err := f.pool.Raw().QueryRow(f.ctx, `SELECT r.request_preparation_ciphertext,r.request_preparation_erased_by,
 k.retired,k.password_change_preparation_retired_by,j.state
 FROM identity.request_key_mappings r JOIN identity.identity_command_id_claims k USING(command_id)
 JOIN identity.commands j ON (j.tenant_id,j.purpose,j.command_id)=(k.tenant_id,k.purpose,k.command_id)
 WHERE r.command_id=$1`, f.key).Scan(&input, &erased, &retired, &marker, &state); err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(input, unclaimedPasswordChangeRetirementOpaqueInput) || len(erased) != 0 || retired || len(marker) != 0 || state != "pending" {
					t.Fatal("failed retirement changed the winning original claim, journal or ciphertext")
				}
			}
			if f.snapshot(t, f.pool.Raw()) != winningCustody {
				t.Fatal("losing native transaction changed the winner's complete retained custody")
			}
		})
	}
}

var unclaimedPasswordChangeRetirementOpaqueInput = []byte("opaque authenticated native password-change input")

type unclaimedPasswordChangeRetirementNativeOwner struct {
	scopeFeatureParticipant
	expected             RequestKeyPreparationBinding
	subject              identity.UserID
	matched, failOnMatch bool
	calls, prepares      int
}

func (*unclaimedPasswordChangeRetirementNativeOwner) Descriptor() ContributorDescriptor {
	return passwordChangeInputRegistration.Contributor
}

func (*unclaimedPasswordChangeRetirementNativeOwner) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{passwordChangeInputRegistration.Operation}
}

func (o *unclaimedPasswordChangeRetirementNativeOwner) PrepareRequestKey(context.Context, RequestKeyPreparationBinding, identity.RequestIntent) ([]byte, error) {
	o.prepares++
	return bytes.Clone(unclaimedPasswordChangeRetirementOpaqueInput), nil
}

func (o *unclaimedPasswordChangeRetirementNativeOwner) MatchPasswordChangeRequestKeySubject(_ context.Context, binding RequestKeyPreparationBinding, input []byte, subject identity.UserID) (bool, error) {
	o.calls++
	if o.failOnMatch || binding != o.expected || subject != o.subject || !bytes.Equal(input, unclaimedPasswordChangeRetirementOpaqueInput) {
		return false, identity.UnavailableError{}
	}
	return o.matched, nil
}

type unclaimedPasswordChangeRetirementNativeFixture struct {
	ctx                 context.Context
	pool                *database.Pool
	coordinator         *Coordinator
	owner               *unclaimedPasswordChangeRetirementNativeOwner
	scope               UserAnonymizeCascadeScope
	selection           UserAnonymizeConsumerSelection
	original, committed identity.CommandID
	key, marker         []byte
	requestKey          identity.IdempotencyKey
	intent              identity.RequestIntent
}

func (f unclaimedPasswordChangeRetirementNativeFixture) begin(t *testing.T) pgx.Tx {
	t.Helper()
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rollbackPreparation(tx) })
	return tx
}

type unclaimedPasswordChangeRetirementQuerier interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func (f unclaimedPasswordChangeRetirementNativeFixture) snapshot(t *testing.T, q unclaimedPasswordChangeRetirementQuerier) string {
	t.Helper()
	var snapshot string
	if err := q.QueryRow(f.ctx, `SELECT jsonb_build_object(
 'claims',(SELECT jsonb_agg(to_jsonb(k) ORDER BY command_id) FROM identity.identity_command_id_claims k),
 'commands',(SELECT jsonb_agg(to_jsonb(c) ORDER BY command_id) FROM identity.commands c),
 'mappings',(SELECT jsonb_agg(to_jsonb(m) ORDER BY command_id) FROM identity.request_key_mappings m),
 'replacements',(SELECT jsonb_agg(to_jsonb(r) ORDER BY command_id) FROM identity_password.replacements r),
 'users',(SELECT jsonb_agg(to_jsonb(u) ORDER BY tenant_id,user_id) FROM identity.users u),
 'cascades',(SELECT jsonb_agg(to_jsonb(a) ORDER BY tenant_id,cascade_id,generation) FROM identity.user_anonymize_cascades a),
 'consumers',(SELECT jsonb_agg(to_jsonb(n) ORDER BY tenant_id,cascade_id,generation,ordinal) FROM identity.user_anonymize_consumers n))::text`).Scan(&snapshot); err != nil {
		t.Fatal("snapshot bounded native custody", err)
	}
	return snapshot
}

// Only the selected mapping's ciphertext/disposition and its previously absent
// claim may change; every other retained row and original metadata must agree.
func (f unclaimedPasswordChangeRetirementNativeFixture) preservedCustody(t *testing.T, q unclaimedPasswordChangeRetirementQuerier) string {
	t.Helper()
	var snapshot string
	if err := q.QueryRow(f.ctx, `SELECT jsonb_build_object(
 'claims',(SELECT jsonb_agg(to_jsonb(k) ORDER BY command_id) FROM identity.identity_command_id_claims k WHERE command_id<>$1),
 'commands',(SELECT jsonb_agg(to_jsonb(c) ORDER BY command_id) FROM identity.commands c),
 'mappings',(SELECT jsonb_agg(CASE WHEN command_id=$1
 THEN to_jsonb(m)-'request_preparation_ciphertext'-'request_preparation_erased_by' ELSE to_jsonb(m) END ORDER BY command_id)
 FROM identity.request_key_mappings m),
 'replacements',(SELECT jsonb_agg(to_jsonb(r) ORDER BY command_id) FROM identity_password.replacements r),
 'users',(SELECT jsonb_agg(to_jsonb(u) ORDER BY tenant_id,user_id) FROM identity.users u),
 'cascades',(SELECT jsonb_agg(to_jsonb(a) ORDER BY tenant_id,cascade_id,generation) FROM identity.user_anonymize_cascades a),
 'consumers',(SELECT jsonb_agg(to_jsonb(n) ORDER BY tenant_id,cascade_id,generation,ordinal) FROM identity.user_anonymize_consumers n))::text`, f.key).Scan(&snapshot); err != nil {
		t.Fatal("snapshot preserved original and unrelated custody", err)
	}
	return snapshot
}

func (f unclaimedPasswordChangeRetirementNativeFixture) assertStaged(t *testing.T, tx pgx.Tx) {
	t.Helper()
	var present, retired, journal, replacement bool
	var erased, marker []byte
	if err := tx.QueryRow(f.ctx, `SELECT r.request_preparation_ciphertext IS NOT NULL,r.request_preparation_erased_by,
 k.retired,k.password_change_preparation_retired_by,
 EXISTS(SELECT 1 FROM identity.commands j WHERE j.command_id=r.command_id),
 EXISTS(SELECT 1 FROM identity_password.replacements p WHERE p.command_id=r.command_id)
 FROM identity.request_key_mappings r JOIN identity.identity_command_id_claims k USING(command_id)
 WHERE r.command_id=$1`, f.key).Scan(&present, &erased, &retired, &marker, &journal, &replacement); err != nil {
		t.Fatal("read staged exact retirement", err)
	}
	if present || !retired || !bytes.Equal(erased, f.marker) || !bytes.Equal(marker, f.marker) || journal || replacement {
		t.Fatal("retirement did not retain only exact input erasure and permanent refusal")
	}
}

func (f unclaimedPasswordChangeRetirementNativeFixture) originalClaim(t *testing.T) claimRequest {
	t.Helper()
	var safe []byte
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT safe_fields FROM identity.request_key_mappings WHERE command_id=$1`, f.key).Scan(&safe); err != nil {
		t.Fatal(err)
	}
	return claimRequest{commandID: f.original, tenant: f.scope.TenantID, purpose: passwordChangeOutputPurpose,
		canonical: bytes.Clone(f.owner.expected.IntentDigest[:]), safeFields: safe}
}

type unclaimedPasswordChangeRetirementTracingTx struct {
	pgx.Tx
	inputReads *int
}

func (tx unclaimedPasswordChangeRetirementTracingTx) Begin(ctx context.Context) (pgx.Tx, error) {
	nested, err := tx.Tx.Begin(ctx)
	if err != nil {
		return nil, err
	}
	return unclaimedPasswordChangeRetirementTracingTx{Tx: nested, inputReads: tx.inputReads}, nil
}

func (tx unclaimedPasswordChangeRetirementTracingTx) QueryRow(ctx context.Context, query string, args ...any) pgx.Row {
	if query == lockPasswordChangeRetirementMappingSQL {
		*tx.inputReads++
	}
	return tx.Tx.QueryRow(ctx, query, args...)
}

func unclaimedPasswordChangeRetirementNativeDatabase(t *testing.T, beforeValidation ...func(unclaimedPasswordChangeRetirementNativeFixture)) unclaimedPasswordChangeRetirementNativeFixture {
	t.Helper()
	ctx, pool := lifecyclePositionDatabase(t)
	privacy := PrivacyExportMigrationSource{Base: StatusMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11}
	credentials := CredentialMigrationSource{Base: privacy, Version: 12}
	registration := PasswordRegistrationMigrationSource{Base: credentials, Version: 13}
	preparation := PreparationMigrationSource{Base: registration, Version: 14}
	admission := AdmissionPreparationMigrationSource{Base: preparation, Version: 15}
	fence := UserAnonymizeFenceMigrationSource{Base: admission, Version: 16, ValidationVersion: 17}
	cascades := UserAnonymizeCascadeMigrationSource{Base: fence, Version: 18}
	keys := RequestKeyMigrationSource{Base: cascades, Version: 19}
	input := RequestKeyPreparationMigrationSource{Base: keys, Version: 20}
	shared := SCIMStandalonePreparationDispositionMigrationSource{Base: input, Version: 21, ValidationVersion: 22}
	change := UserAnonymizePasswordChangeInputMigrationSource{Base: shared, Version: 23}
	installUnlinkPreparationHistory(t, ctx, pool, change)
	// The exact replacement storage shape avoids a cyclic password/postgres
	// import. Only the separately committed comparison original has a row.
	if _, err := pool.Raw().Exec(ctx, `CREATE SCHEMA identity_password;
CREATE TABLE identity_password.replacements (
 tenant_id identity.directory_id NOT NULL,command_id bytea NOT NULL CHECK(octet_length(command_id)=16),
 purpose text COLLATE "C" NOT NULL CHECK(purpose IN ('identity.password.change','identity.password.reset-complete')),
 user_id identity.directory_id NOT NULL,credential_id identity.directory_id NOT NULL,
 before_version identity.version NOT NULL,after_version identity.version NOT NULL,
 binding_digest bytea NOT NULL CHECK(octet_length(binding_digest)=32),PRIMARY KEY(tenant_id,command_id),
 FOREIGN KEY(tenant_id,purpose,command_id) REFERENCES identity.commands(tenant_id,purpose,command_id),
 CHECK(after_version=before_version+1));`); err != nil {
		t.Fatal("install unchanged native replacement comparison shape", err)
	}
	retirement := UserAnonymizePasswordChangeUnclaimedInputRetirementMigrationSource{Base: change, Version: 24, ValidationVersion: 25}
	history, err := retirement.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	installUnlinkPreparationHistory(t, ctx, pool, historicalPhoneRetirementHistorySource(history[:len(history)-1]))
	f := unclaimedPasswordChangeRetirementNativeFixture{ctx: ctx, pool: pool,
		scope:  UserAnonymizeCascadeScope{TenantID: "unclaimed-change-tenant", UserID: "unclaimed-change-user", CascadeID: "AgICAgICAgICAgICAgICAg", Generation: 1},
		marker: bytes.Repeat([]byte{2}, 16)}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES($1,$2,'active',1)`, string(f.scope.TenantID), string(f.scope.UserID)); err != nil {
		t.Fatal(err)
	}
	f.owner = &unclaimedPasswordChangeRetirementNativeOwner{subject: f.scope.UserID, matched: true}
	f.coordinator = phonePreparationCoordinator(t, pool, false, f.owner)
	request := RequestKeyScope{TenantID: f.scope.TenantID, ActorID: identity.ActorID(f.scope.UserID), ActorKind: authorization.SubjectUser, Method: "POST", RouteID: passwordChangeOutputPurpose}
	f.intent, err = identity.NewRequestIntent(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"unclaimed-password-change-original", "committed-password-change-comparison"} {
		key, err := identity.NewIdempotencyKey([]byte(name))
		if err != nil {
			t.Fatal(err)
		}
		binding, wire, err := f.coordinator.ResolvePreparedRequestKey(ctx, request, key, f.intent, requestKeyCaller(request), passwordChangeInputRegistration, f.owner)
		clear(wire)
		if err != nil {
			t.Fatal("prepare actual keyed native original before pending admission", err)
		}
		if name == "unclaimed-password-change-original" {
			f.owner.expected, f.original, f.requestKey = binding, binding.Admission.CommandID, key
			f.key, err = base64.RawURLEncoding.Strict().DecodeString(string(f.original))
			if err != nil {
				t.Fatal(err)
			}
		} else {
			f.committed = binding.Admission.CommandID
		}
	}
	contracts := testUserAnonymizeContracts()
	f.selection = UserAnonymizeConsumerSelection{ID: passwordOutputConsumer, Contract: contracts[passwordOutputConsumer], RetentionPolicyVersion: 7}
	manifest, err := freezeUserAnonymizeConsumers(contracts)
	if err != nil {
		t.Fatal(err)
	}
	committedKey, err := base64.RawURLEncoding.Strict().DecodeString(string(f.committed))
	if err != nil {
		t.Fatal(err)
	}
	anonymize := identity.CommandID(base64.RawURLEncoding.EncodeToString(f.marker))
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES($1,$2,'identity.password.change',decode(repeat('01',32),'hex'),1,decode('a0','hex')),
 ($3,$2,'identity.user.anonymize',decode(repeat('01',32),'hex'),1,decode('a0','hex'));
INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,
 result_version,terminal_class,result,terminal_at)
 SELECT command_id,tenant_id,purpose,'committed',1,1,command_id,now(),now(),now(),now(),1,'committed',decode('a0','hex'),now()
 FROM identity.identity_command_id_claims WHERE command_id IN ($1,$3);
INSERT INTO identity_password.replacements(tenant_id,command_id,purpose,user_id,credential_id,before_version,after_version,binding_digest)
 VALUES($2,$1,'identity.password.change',$4,'comparison-password',1,2,decode(repeat('03',32),'hex'));
UPDATE identity.users SET status='suspended',version=2,authority_version=2,privacy_epoch=2,privacy_disposition='anonymization-pending'
 WHERE tenant_id=$2 AND user_id=$4;
INSERT INTO identity.user_anonymize_cascades(tenant_id,cascade_id,generation,user_id,command_key,operation,manifest_version,manifest_fingerprint,
 before_user_version,user_version,before_authority_version,authority_version,before_privacy_epoch,privacy_epoch,legal_hold,legal_hold_version,
 retention_policy_version,trigger_event_id,trigger_event_type,trigger_schema_version,requested_at,deadline,state)
 VALUES($2,$5,1,$4,$3,'identity.user.anonymize','identity-lifecycle-consumers-v1',decode(repeat('02',32),'hex'),
 1,2,1,2,1,2,false,1,7,$6,'identity.anonymization_requested.v1',1,now(),now()+interval '1 hour','pending');
INSERT INTO identity.user_anonymize_consumers(tenant_id,cascade_id,generation,ordinal,consumer_id,contract_version,contract_fingerprint)
 SELECT $2,$5,1,m.ordinality-1,m.entry->>'consumer_id',(m.entry->>'contract_version')::bigint,decode(m.entry->>'contract_fingerprint','hex')
 FROM jsonb_array_elements($7::text::jsonb) WITH ORDINALITY AS m(entry,ordinality)`, pgx.QueryExecModeSimpleProtocol,
		committedKey, string(f.scope.TenantID), f.marker, string(f.scope.UserID), string(f.scope.CascadeID), lifecycleEventID(anonymize, 0), manifest); err != nil {
		t.Fatal("install exact native committed comparison and checked pending Password admission", err)
	}
	for _, check := range beforeValidation {
		check(f)
	}
	installUnlinkPreparationHistory(t, ctx, pool, retirement)
	return f
}
