//go:build integration

package postgres

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Kernel tests prove opaque tuple custody and the exact database lock boundary.
// Authentication of the subject/ciphertext is the native Password owner's proof.
func phonePreparationProvenanceDatabase(t *testing.T) (context.Context, *database.Pool) {
	t.Helper()
	ctx, pool := lifecyclePositionDatabase(t)
	privacy := PrivacyExportMigrationSource{Base: StatusMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11}
	keys := RequestKeyMigrationSource{Base: privacy, Version: 12}
	prepared := RequestKeyPreparationMigrationSource{Base: keys, Version: 13}
	// This actual optional history replaces the broad UPDATE prohibition with
	// its narrow erasure guard. New subject immutability must survive that mode.
	disposition := SCIMStandalonePreparationDispositionMigrationSource{Base: prepared, Version: 14, ValidationVersion: 15}
	history, err := disposition.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	installPhonePreparationProvenanceHistory(t, ctx, pool, history)
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version)
 VALUES('phone-tenant','recipient-a','active',1),('phone-tenant','recipient-b','active',1),
 ('other-tenant','recipient-a','active',1)`); err != nil {
		t.Fatal(err)
	}
	return ctx, pool
}

func installPhonePreparationProvenanceHistory(t *testing.T, ctx context.Context, pool *database.Pool, history []migrations.Migration) {
	t.Helper()
	for _, step := range history {
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, step.UpSQL()); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal("install exact phone preparation phase", step.Name(), err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
}

func phonePreparationCoordinator(t *testing.T, pool *database.Pool, selected bool, owner RequestKeyPreparationContributor) *Coordinator {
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
	keys.PhonePasswordResetRequestPreparationProvenance = selected
	c, err := NewCoordinatorWithRequestKeys(pool, registry, CoordinatorConfig{IssuanceWithoutPrivacy: true, MaximumDuration: 4 * time.Second, LeaseDuration: time.Second,
		CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}}, keys)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestPhonePasswordResetRequestPreparationProvenanceAtomicMapping(t *testing.T) {
	ctx, pool := phonePreparationProvenanceDatabase(t)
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
	original, wire, err := legacy.ResolvePreparedRequestKey(ctx, scope, key("legacy-before-expand"), intent, requestKeyCaller(scope), phoneResetRequestInputRegistration, legacyOwner)
	if err != nil || len(wire) != 1 {
		t.Fatal("unselected legacy writer required new schema", err)
	}
	var before string
	if err := pool.Raw().QueryRow(ctx, `SELECT to_jsonb(m)::text FROM identity.request_key_mappings m`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	history, err := (PhonePasswordResetRequestPreparationProvenanceMigrationSource{Version: 16, ValidationVersion: 17}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	installPhonePreparationProvenanceHistory(t, ctx, pool, history)
	var after string
	if err := pool.Raw().QueryRow(ctx, `SELECT (to_jsonb(m)-'phone_reset_request_preparation_subject_id')::text
 FROM identity.request_key_mappings m`).Scan(&after); err != nil || after != before {
		t.Fatal("expansion rewrote existing immutable mapping bytes", err)
	}
	var calls atomic.Int32
	owner := &phoneRequestPreparationParticipant{prepare: func(context.Context, RequestKeyPreparationBinding, identity.RequestIntent) ([]byte, identity.UserID, error) {
		n := calls.Add(1)
		subject := identity.UserID("recipient-a")
		if n%2 == 0 {
			subject = "recipient-b"
		}
		return []byte(subject), subject, nil
	}}
	selected := phonePreparationCoordinator(t, pool, true, owner)
	legacyAgain, legacyWire, err := selected.ResolvePreparedRequestKey(ctx, scope, key("legacy-before-expand"), intent, requestKeyCaller(scope), phoneResetRequestInputRegistration, owner)
	if err != nil || legacyAgain != original || !bytes.Equal(legacyWire, wire) || calls.Load() != 0 {
		t.Fatal("selected restart changed or regenerated legacy preparation", err)
	}
	var unknown bool
	if err := pool.Raw().QueryRow(ctx, `SELECT phone_reset_request_preparation_subject_id IS NULL FROM identity.request_key_mappings`).Scan(&unknown); err != nil || !unknown {
		t.Fatal("legacy replay fabricated a known subject", err)
	}
	if admission, err := selected.ResolveRequestKey(ctx, scope, key("bypass-selected-lane"), intent, requestKeyCaller(scope)); err == nil || admission != (RequestKeyAdmission{}) {
		t.Fatal("selected phone lane allowed unprepared allocation")
	}
	ready := make(chan struct{}, 2)
	release := make(chan struct{})
	var releaseOnce sync.Once
	raceOwner := &phoneRequestPreparationParticipant{prepare: func(call context.Context, b RequestKeyPreparationBinding, i identity.RequestIntent) ([]byte, identity.UserID, error) {
		wire, subject, err := owner.PreparePhonePasswordResetRequestKey(call, b, i)
		ready <- struct{}{}
		select {
		case <-release:
		case <-call.Done():
			return nil, "", call.Err()
		}
		return wire, subject, err
	}}
	raceCoordinator := phonePreparationCoordinator(t, pool, true, raceOwner)
	type result struct {
		binding RequestKeyPreparationBinding
		wire    []byte
		err     error
	}
	results := make(chan result, 2)
	raceContext, cancelRace := context.WithTimeout(ctx, 5*time.Second)
	var raceWorkers sync.WaitGroup
	defer func() {
		cancelRace()
		releaseOnce.Do(func() { close(release) })
		raceWorkers.Wait()
	}()
	for range 2 {
		raceWorkers.Add(1)
		go func() {
			defer raceWorkers.Done()
			b, w, e := raceCoordinator.ResolvePreparedRequestKey(raceContext, scope, key("concurrent-original"), intent, requestKeyCaller(scope), phoneResetRequestInputRegistration, raceOwner)
			results <- result{b, w, e}
		}()
	}
	for range 2 {
		select {
		case <-ready:
		case <-raceContext.Done():
			t.Fatal("concurrent first candidates did not both reach native preparation")
		}
	}
	releaseOnce.Do(func() { close(release) })
	a, b := <-results, <-results
	if a.err != nil || b.err != nil || a.binding != b.binding || !bytes.Equal(a.wire, b.wire) || calls.Load() != 2 {
		t.Fatal("concurrent first writers did not recover one original mapping", a.err, b.err)
	}
	var storedSubject string
	var storedWire []byte
	if err := pool.Raw().QueryRow(ctx, `SELECT phone_reset_request_preparation_subject_id,request_preparation_ciphertext
 FROM identity.request_key_mappings WHERE command_id=decode(translate($1,'-_','+/')||'==','base64')`, string(a.binding.Admission.CommandID)).Scan(&storedSubject, &storedWire); err != nil || storedSubject != string(a.wire) || !bytes.Equal(storedWire, a.wire) {
		t.Fatal("winning mapping mixed ciphertext and subject from different native invocations", err)
	}
	if storedSubject == string(scope.ActorID) {
		t.Fatal("initiating actor was mistaken for authenticated recipient")
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET status='suspended',privacy_disposition='anonymization-pending'
 WHERE tenant_id='phone-tenant' AND user_id=$1`, storedSubject); err != nil {
		t.Fatal(err)
	}
	replayCalls := calls.Load()
	replay, replayWire, err := selected.ResolvePreparedRequestKey(ctx, scope, key("concurrent-original"), intent, requestKeyCaller(scope), phoneResetRequestInputRegistration, owner)
	if err != nil || replay != a.binding || !bytes.Equal(replayWire, a.wire) || calls.Load() != replayCalls {
		t.Fatal("existing mapping replay repeated callback or re-entered new-write fence", err)
	}
	blockedOwner := &phoneRequestPreparationParticipant{prepare: func(context.Context, RequestKeyPreparationBinding, identity.RequestIntent) ([]byte, identity.UserID, error) {
		return []byte{7}, identity.UserID(storedSubject), nil
	}}
	blocked := phonePreparationCoordinator(t, pool, true, blockedOwner)
	blockedKey := key("late-native-known-subject")
	if b, w, err := blocked.ResolvePreparedRequestKey(ctx, scope, blockedKey, intent, requestKeyCaller(scope), phoneResetRequestInputRegistration, blockedOwner); err == nil || b != (RequestKeyPreparationBinding{}) || w != nil {
		t.Fatal("new native preparation survived pending root admission or disclosed custody", err)
	}
	blockedDigest, err := blockedKey.Digest([32]byte{8})
	if err != nil {
		t.Fatal(err)
	}
	var deniedMappings int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.request_key_mappings WHERE key_digest=$1`, blockedDigest[:]).Scan(&deniedMappings); err != nil || deniedMappings != 0 {
		t.Fatal("denied native preparation retained a mapping or recipient", err)
	}
	// An opted-in writer cannot omit its native subject to bypass the root fence.
	unknownOwner := &phoneRequestPreparationParticipant{prepare: func(context.Context, RequestKeyPreparationBinding, identity.RequestIntent) ([]byte, identity.UserID, error) {
		return []byte(storedSubject), "", nil
	}}
	unknownCoordinator := phonePreparationCoordinator(t, pool, true, unknownOwner)
	unknownKey := key("native-unknown")
	if b, w, err := unknownCoordinator.ResolvePreparedRequestKey(ctx, scope, unknownKey, intent, requestKeyCaller(scope), phoneResetRequestInputRegistration, unknownOwner); err == nil || b != (RequestKeyPreparationBinding{}) || w != nil {
		t.Fatal("selected native writer retained preparation without an authenticated subject", err)
	}
	unknownDigest, err := unknownKey.Digest([32]byte{8})
	if err != nil {
		t.Fatal(err)
	}
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.request_key_mappings WHERE key_digest=$1`, unknownDigest[:]).Scan(&deniedMappings); err != nil || deniedMappings != 0 {
		t.Fatal("selected unknown recipient retained new custody", err)
	}
	if _, _, err := legacy.ResolvePreparedRequestKey(ctx, scope, key("legacy-after-expand"), intent, requestKeyCaller(scope), phoneResetRequestInputRegistration, legacyOwner); err != nil {
		t.Fatal("compatible expansion disabled old writers", err)
	}
	for _, subject := range []any{nil, "other-recipient"} {
		if _, err := pool.Raw().Exec(ctx, `UPDATE identity.request_key_mappings SET phone_reset_request_preparation_subject_id=$2
 WHERE command_id=decode(translate($1,'-_','+/')||'==','base64')`, string(a.binding.Admission.CommandID), subject); err != nil {
			state, ok := errors.AsType[*pgconn.PgError](err)
			if !ok || state.ConstraintName != "identity_phone_reset_request_preparation_subject_immutable" {
				t.Fatal("subject mutation did not reach independent immutability guard", err)
			}
		} else {
			t.Fatal("existing mapping subject was mutable")
		}
	}
}

func TestPhonePasswordResetRequestPreparationProvenanceRootFence(t *testing.T) {
	ctx, pool := phonePreparationProvenanceDatabase(t)
	history, err := (PhonePasswordResetRequestPreparationProvenanceMigrationSource{Version: 16, ValidationVersion: 17}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	installPhonePreparationProvenanceHistory(t, ctx, pool, history)
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.request_key_namespaces VALUES('phone-fence',decode(repeat('01',32),'hex'))`); err != nil {
		t.Fatal(err)
	}
	const insert = `INSERT INTO identity.request_key_mappings(namespace,tenant_id,actor_id,actor_kind,method,route_id,
 key_digest,command_id,fingerprint,fingerprint_key_version,safe_fields,request_preparation_identity,request_preparation_ciphertext,
 phone_reset_request_preparation_subject_id)
 VALUES('phone-fence',$1,'initiating-service','service-account','POST',$2,
 decode(lpad(to_hex($3::int),64,'0'),'hex'),decode(lpad(to_hex($3::int),32,'0'),'hex'),decode(repeat('02',32),'hex'),1,
 decode('a0','hex'),$4,decode('0102','hex'),$5)`
	begin := func(t *testing.T) pgx.Tx {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = rollbackPreparation(tx) })
		return tx
	}
	for index, commit := range []bool{false, true} {
		t.Run(fmt.Sprintf("anonymization-first-commit-%t", commit), func(t *testing.T) {
			pending, writer := begin(t), begin(t)
			if _, err := pending.Exec(ctx, `UPDATE identity.users SET status='suspended',privacy_disposition='anonymization-pending'
 WHERE tenant_id='phone-tenant' AND user_id='recipient-a'`); err != nil {
				t.Fatal(err)
			}
			finished := make(chan error, 1)
			writerPID := writer.Conn().PgConn().PID()
			call, cancel := context.WithTimeout(ctx, 3*time.Second)
			defer cancel()
			joined := false
			defer func() {
				_ = rollbackPreparation(pending)
				cancel()
				if !joined {
					<-finished
				}
			}()
			go func() {
				_, err := writer.Exec(call, insert, "phone-tenant", phoneResetRequestOutputPurpose, index+1, phoneResetRequestInputIdentity[:], "recipient-a")
				finished <- err
			}()
			waitPhonePreparationRootLock(t, ctx, pool, writerPID)
			if commit {
				err = pending.Commit(ctx)
			} else {
				err = pending.Rollback(ctx)
			}
			if err != nil {
				t.Fatal(err)
			}
			err = <-finished
			joined = true
			if commit {
				state, ok := errors.AsType[*pgconn.PgError](err)
				if !ok || state.Code != "23514" || state.ConstraintName != "identity_phone_reset_request_preparation_subject_admission" {
					t.Fatal("late preparation survived committed destructive admission", err)
				}
			} else if err != nil {
				t.Fatal("rolled-back admission still prevented active-root preparation", err)
			}
			if err := writer.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
		})
	}
	t.Run("preparation-first-root-update-waits", func(t *testing.T) {
		writer, pending := begin(t), begin(t)
		if _, err := writer.Exec(ctx, insert, "phone-tenant", phoneResetRequestOutputPurpose, 10, phoneResetRequestInputIdentity[:], "recipient-b"); err != nil {
			t.Fatal(err)
		}
		finished := make(chan error, 1)
		pendingPID := pending.Conn().PgConn().PID()
		call, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		joined := false
		defer func() {
			_ = rollbackPreparation(writer)
			cancel()
			if !joined {
				<-finished
			}
		}()
		go func() {
			_, err := pending.Exec(call, `UPDATE identity.users SET status='suspended',privacy_disposition='anonymization-pending'
 WHERE tenant_id='phone-tenant' AND user_id='recipient-b'`)
			finished <- err
		}()
		waitPhonePreparationRootLock(t, ctx, pool, pendingPID)
		if err := writer.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		if err := <-finished; err != nil {
			joined = true
			t.Fatal(err)
		}
		joined = true
		var visible bool
		if err := pending.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM identity.request_key_mappings
 WHERE phone_reset_request_preparation_subject_id='recipient-b')`).Scan(&visible); err != nil || !visible {
			t.Fatal("admission could not see preparation ordered before its root update", err)
		}
		if err := pending.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
	})
	for _, tc := range []struct{ tenant, subject string }{{"missing-tenant", "recipient-b"}, {"phone-tenant", "missing-subject"}, {"phone-tenant", "recipient-a"}} {
		if _, err := pool.Raw().Exec(ctx, insert, tc.tenant, phoneResetRequestOutputPurpose, 20, phoneResetRequestInputIdentity[:], tc.subject); err == nil {
			t.Fatal("missing, cross-tenant or inactive root accepted known preparation")
		}
	}
	if _, err := pool.Raw().Exec(ctx, insert, "other-tenant", phoneResetRequestOutputPurpose, 21, phoneResetRequestInputIdentity[:], "recipient-a"); err != nil {
		t.Fatal("same subject identifier in another active tenant was blocked", err)
	}
	for _, tc := range []struct {
		route   string
		profile []byte
	}{{"identity.unrelated", phoneResetRequestInputIdentity[:]}, {phoneResetRequestOutputPurpose, make([]byte, 32)}} {
		if _, err := pool.Raw().Exec(ctx, insert, "phone-tenant", tc.route, 22, tc.profile, "recipient-b"); err == nil {
			t.Fatal("foreign route/profile attached native phone provenance")
		}
	}
	if _, err := pool.Raw().Exec(ctx, insert, "missing-tenant", "identity.unrelated", 23, make([]byte, 32), nil); err != nil {
		t.Fatal("unrelated preparation without selected provenance was fenced", err)
	}
}

func waitPhonePreparationRootLock(t *testing.T, ctx context.Context, pool *database.Pool, pid uint32) {
	t.Helper()
	call, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	for {
		var waiting bool
		if err := pool.Raw().QueryRow(call, `SELECT cardinality(pg_catalog.pg_blocking_pids($1))>0`, int32(pid)).Scan(&waiting); err != nil {
			t.Fatal("root fence did not acquire the expected lock wait", err)
		}
		if waiting {
			return
		}
		select {
		case <-call.Done():
			t.Fatal("operation did not reach root lock")
		case <-time.After(time.Millisecond):
		}
	}
}
