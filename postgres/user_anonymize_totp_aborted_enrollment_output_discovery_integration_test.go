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
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

func TestTOTPAbortedEnrollmentOutputDiscoveryNativePagesAndSeparateErasure(t *testing.T) {
	f := newTOTPAbortedEnrollmentDiscoveryFixture(t, 19, 16, nil)
	before := f.snapshot(t, f.pool.Raw())
	tx := f.begin(t)
	first, err := f.list(tx, "", 16)
	if err != nil || len(first.Originals) != 0 || !first.More || first.Held || first.NextAfter != f.originals[15] || len(f.owner.seen) != 0 {
		t.Fatal("mapping-only prefix was not bounded before candidate matching", first, err)
	}
	second, err := f.list(tx, first.NextAfter, 2)
	if err != nil || !slices.Equal(second.Originals, f.originals[16:18]) || !second.More || second.NextAfter != f.originals[17] || !slices.Equal(f.owner.seen, f.originals[16:18]) {
		t.Fatal("typed cursor lost digest-order candidates or authenticated lookahead", second, err)
	}
	last, err := f.list(tx, second.NextAfter, 2)
	if err != nil || !slices.Equal(last.Originals, f.originals[18:]) || last.More || last.Held || last.NextAfter != "" {
		t.Fatal("attached-denied candidate tail did not terminate", last, err)
	}
	empty, err := f.list(tx, f.originals[18], 2)
	if err != nil || len(empty.Originals) != 0 || empty.NextAfter != "" || empty.More || empty.Held {
		t.Fatal("empty tail disclosed progress", empty, err)
	}
	if f.snapshot(t, tx) != before {
		t.Fatal("candidate list changed original material or pending admission")
	}
	if err := tx.Commit(f.ctx); err != nil || f.snapshot(t, f.pool.Raw()) != before {
		t.Fatal("candidate list committed an effect", err)
	}
	erase := f.begin(t)
	selection := UserAnonymizeTOTPEnrollmentOutputSelection{Contract: f.selection.Contract, RetentionPolicyVersion: f.selection.RetentionPolicyVersion}
	got, err := f.coordinator.StageUserAnonymizeTOTPAbortedEnrollmentOutputErasure(f.ctx, erase, f.scope, f.originals[16], selection, f.owner)
	if err != nil || got != UserAnonymizeTOTPAbortedEnrollmentOutputStaged {
		t.Fatal("separate exact eraser refused authenticated candidate", got, err)
	}
	if err := erase.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	var outputGone, retained bool
	key, _ := base64.RawURLEncoding.DecodeString(string(f.originals[16]))
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT j.preparation_ciphertext IS NULL,
 j.state='aborted' AND j.terminal_class='denied' AND j.command_plan=j.preparation_declaration
 AND m.request_preparation_ciphertext IS NOT NULL AND k.safe_fields IS NOT NULL
 FROM identity.commands j JOIN identity.identity_command_id_claims k USING(command_id)
 JOIN identity.request_key_mappings m USING(command_id) WHERE j.command_id=$1`, key).Scan(&outputGone, &retained); err != nil || !outputGone || !retained {
		t.Fatal("exact erasure did not preserve original input/receipt custody", err)
	}
	refreshed, err := f.list(f.begin(t), f.originals[15], 16)
	if err != nil || !slices.Equal(refreshed.Originals, f.originals[17:]) || refreshed.More || refreshed.Held {
		t.Fatal("disposed output remained a candidate", refreshed, err)
	}
}

func TestTOTPAbortedEnrollmentOutputDiscoveryNativeAdmissionAndCursors(t *testing.T) {
	f := newTOTPAbortedEnrollmentDiscoveryFixture(t, 2, 0, nil)
	for _, variant := range []string{"foreign-user", "foreign-tenant", "generation", "contract", "retention", "missing-cursor", "foreign-cursor", "unregistered-owner"} {
		t.Run(variant, func(t *testing.T) {
			scope, selection, after := f.scope, f.selection, identity.CommandID("")
			owner := RequestKeyPreparationContributor(f.owner)
			switch variant {
			case "foreign-user":
				scope.UserID = "other"
			case "foreign-tenant":
				scope.TenantID = "other"
			case "generation":
				scope.Generation++
			case "contract":
				selection.Contract.Version++
			case "retention":
				selection.RetentionPolicyVersion++
			case "missing-cursor":
				after = "AAAAAAAAAAAAAAAAAAAAAQ"
			case "foreign-cursor":
				after = f.foreign
			case "unregistered-owner":
				owner = &totpAbortedEnrollmentOwner{}
			}
			f.owner.seen = nil
			tx := f.begin(t)
			got, err := f.coordinator.ListUserAnonymizeTOTPAbortedEnrollmentOutputCandidates(f.ctx, tx, scope, selection, after, 16, owner)
			assertTOTPAbortedDiscoveryUnknown(t, got, err)
			if len(f.owner.seen) != 0 {
				t.Fatal("foreign admission or cursor reached sealed input")
			}
		})
	}
}

func TestTOTPAbortedEnrollmentOutputDiscoveryNativeHoldBeforeOptionalStorage(t *testing.T) {
	f := newTOTPAbortedEnrollmentDiscoveryFixture(t, 1, 0, nil)
	tx := f.begin(t)
	if _, err := tx.Exec(f.ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=2,privacy_epoch=privacy_epoch+1
 WHERE tenant_id=$1 AND user_id=$2;
 ALTER TABLE identity.commands DISABLE TRIGGER identity_totp_aborted_enrollment_output_update`, pgx.QueryExecModeSimpleProtocol, string(f.scope.TenantID), string(f.scope.UserID)); err != nil {
		t.Fatal(err)
	}
	for _, owner := range []RequestKeyPreparationContributor{nil, &totpAbortedEnrollmentOwner{}} {
		got, err := f.coordinator.ListUserAnonymizeTOTPAbortedEnrollmentOutputCandidates(f.ctx, tx, f.scope, f.selection, "", 1, owner)
		assertTOTPAbortedDiscoveryUnknown(t, got, err)
		if !errors.As(err, new(identity.InvalidInputError)) {
			t.Fatal("hold-only response accepted an unregistered native owner", err)
		}
	}
	got, err := f.list(tx, "AAAAAAAAAAAAAAAAAAAAAQ", 1)
	if err != nil || !got.Held || len(got.Originals) != 0 || got.NextAfter != "" || got.More || len(f.owner.seen) != 0 {
		t.Fatal("hold reached optional readiness, foreign cursor or input", got, err)
	}
	if err := tx.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	missing := f.begin(t)
	if _, err := missing.Exec(f.ctx, `ALTER TABLE identity.commands DISABLE TRIGGER identity_totp_aborted_enrollment_output_update`); err != nil {
		t.Fatal(err)
	}
	got, err = f.list(missing, "", 1)
	assertTOTPAbortedDiscoveryUnknown(t, got, err)
	if len(f.owner.seen) != 0 {
		t.Fatal("missing readiness reached sealed input")
	}
}

func TestTOTPAbortedEnrollmentOutputDiscoveryNativeDoesNotLockOriginals(t *testing.T) {
	f := newTOTPAbortedEnrollmentDiscoveryFixture(t, 1, 0, nil)
	key, _ := base64.RawURLEncoding.DecodeString(string(f.originals[0]))
	locked := f.begin(t)
	if _, err := locked.Exec(f.ctx, `SELECT command_id FROM identity.identity_command_id_claims WHERE command_id=$1 FOR UPDATE;
 SELECT command_id FROM identity.commands WHERE command_id=$1 FOR UPDATE;
 SELECT command_id FROM identity.request_key_mappings WHERE command_id=$1 FOR UPDATE`, pgx.QueryExecModeSimpleProtocol, key); err != nil {
		t.Fatal(err)
	}
	got, err := f.list(f.begin(t), "", 1)
	if err != nil || !slices.Equal(got.Originals, f.originals) || got.More || got.Held {
		t.Fatal("root-held list waited for or acquired original locks", got, err)
	}
}

func TestTOTPAbortedEnrollmentOutputDiscoveryNativePartitions(t *testing.T) {
	for _, mode := range []string{"pending", "unattached", "foreign-claim", "malformed-receipt", "different-user", "different-method", "unavailable-input", "panic"} {
		t.Run(mode, func(t *testing.T) {
			f := newTOTPAbortedEnrollmentDiscoveryFixture(t, 2, 0, func(o *commandObservation, index int) {
				if index != 1 {
					return
				}
				switch mode {
				case "pending":
					o.state, o.class, o.resultVersion, o.result = new("pending"), nil, nil, nil
				case "unattached":
					o.plan = nil
				case "foreign-claim":
					o.tenant = "foreign-claim"
				case "malformed-receipt":
					o.result = []byte(`{}`)
				case "different-user":
					binding, feature, err := decodeObservedScope(o.scope)
					if err != nil {
						t.Fatal(err)
					}
					binding.UserID, binding.ActorID = "other", "other"
					o.scope = commandSafeFields(binding, feature)
				}
			})
			if mode == "different-method" || mode == "unavailable-input" || mode == "panic" {
				f.owner.reject, f.owner.mode = f.originals[1], mode
			}
			tx := f.begin(t)
			before := f.snapshot(t, tx)
			got, err := f.list(tx, "", 16)
			if mode == "pending" || mode == "unattached" {
				if err != nil || !slices.Equal(got.Originals, f.originals[:1]) || got.More || got.Held || !slices.Equal(f.owner.seen, f.originals[:1]) {
					t.Fatal("outside-profile history was authenticated or became a candidate", got, err)
				}
			} else {
				assertTOTPAbortedDiscoveryUnknown(t, got, err)
			}
			if f.snapshot(t, tx) != before {
				t.Fatal("failed or skipped candidate list changed custody")
			}
		})
	}
}

type totpAbortedDiscoveryFixture struct {
	ctx         context.Context
	pool        *database.Pool
	scope       UserAnonymizeCascadeScope
	selection   UserAnonymizeConsumerSelection
	coordinator *Coordinator
	owner       *totpAbortedDiscoveryOwner
	originals   []identity.CommandID
	foreign     identity.CommandID
}

type totpAbortedDiscoveryOwner struct {
	totpAbortedEnrollmentOwner
	entries map[identity.CommandID]*totpAbortedEnrollmentOwner
	seen    []identity.CommandID
	reject  identity.CommandID
	mode    string
}

func (o *totpAbortedDiscoveryOwner) MatchTOTPEnrollmentCustody(ctx context.Context, b RequestKeyPreparationBinding, input []byte, original identity.CommandBinding) (bool, error) {
	o.seen = append(o.seen, original.CommandID)
	if original.CommandID == o.reject {
		switch o.mode {
		case "different-method":
			return false, nil
		case "panic":
			panic("private codec diagnostic")
		default:
			return false, errors.New("private codec diagnostic")
		}
	}
	entry := o.entries[original.CommandID]
	if entry == nil {
		return false, errors.New("unexpected original")
	}
	return entry.MatchTOTPEnrollmentCustody(ctx, b, input, original)
}

// Kernel-only benign storage fixture. Native cryptography, genuine producer
// and session-attribution proof belong to the separate MFA/Reference witness.
func newTOTPAbortedEnrollmentDiscoveryFixture(t *testing.T, count, skipped int, change func(*commandObservation, int)) *totpAbortedDiscoveryFixture {
	t.Helper()
	ctx, pool, scope, committed, _ := totpEnrollmentOutputDatabase(t)
	for _, source := range []migrations.Source{
		UserAnonymizeTOTPEnrollmentOutputMigrationSource{Version: 20, ValidationVersion: 21},
		UserAnonymizeTOTPAbortedEnrollmentOutputMigrationSource{Version: 22, ValidationVersion: 23},
	} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range history {
			if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("install additive output disposition history", err)
			}
		}
	}
	committedSpec, _ := committed.Feature()
	f := &totpAbortedDiscoveryFixture{ctx: ctx, pool: pool, scope: scope, foreign: committedSpec.Binding.CommandID,
		selection: UserAnonymizeConsumerSelection{ID: "identity/mfa", Contract: testUserAnonymizeContracts()["identity/mfa"], RetentionPolicyVersion: 7},
		owner:     &totpAbortedDiscoveryOwner{entries: make(map[identity.CommandID]*totpAbortedEnrollmentOwner)}}
	for index := 0; index < count; index++ {
		// Digest order intentionally differs from command order.
		key := bytes.Repeat([]byte{0x4b}, 16)
		key[14], key[15] = byte((count-index)/256), byte(count-index)
		original := identity.CommandID(base64.RawURLEncoding.EncodeToString(key))
		f.originals = append(f.originals, original)
		_, command, o := totpAbortedEnrollmentObservationFor(t, "totp", scope, original)
		spec, _ := command.Feature()
		c, entry, mapping := totpAbortedEnrollmentMapping(t, spec.Binding)
		f.owner.entries[original] = entry
		if f.coordinator == nil {
			f.coordinator = c
			var err error
			f.coordinator.registry, err = NewContributorRegistry([]Contributor{f.owner})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.request_key_namespaces(namespace,key_identity) VALUES($1,$2)`, c.requestKeys.Namespace, mapping[5]); err != nil {
				t.Fatal(err)
			}
		}
		digest := make([]byte, 32)
		digest[30], digest[31] = byte((index+1)/256), byte(index+1)
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.request_key_mappings(namespace,tenant_id,actor_id,actor_kind,method,route_id,key_digest,command_id,
 fingerprint,fingerprint_key_version,safe_fields,request_preparation_identity,request_preparation_ciphertext)
 VALUES($1,$2,$3,'user','POST','identity.mfa.enable',$4,$5,$6,1,$7,$8,$9)`, c.requestKeys.Namespace, string(scope.TenantID), string(scope.UserID), digest, key, mapping[2], mapping[1], mapping[4], mapping[6]); err != nil {
			t.Fatal("retain immutable native input mapping", err)
		}
		if index < skipped {
			continue
		}
		if change != nil {
			change(&o, index)
		}
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES($1,$2,'identity.mfa.enable',$3,1,$4);
 INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,
 result_version,terminal_class,result,terminal_at,command_plan,preparation_profile,preparation_started_generation,preparation_ciphertext_generation,preparation_ciphertext,preparation_declaration)
 VALUES($1,$2,'identity.mfa.enable',$5,3,3,$1,now(),now(),now(),now(),
 $6,$7,$8,CASE WHEN $5='pending' THEN NULL ELSE now() END,$9,4,2,2,decode(repeat('5a',64),'hex'),$10)`,
			pgx.QueryExecModeSimpleProtocol, key, o.tenant, o.fingerprint, o.scope, *o.state, o.resultVersion, o.class, o.result, o.plan, o.declaration); err != nil {
			t.Fatal("retain exact native attached-denied enrollment history", err)
		}
	}
	return f
}

func (f *totpAbortedDiscoveryFixture) begin(t *testing.T) pgx.Tx {
	t.Helper()
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rollbackPreparation(tx) })
	if _, err := tx.Exec(f.ctx, `SET LOCAL statement_timeout='2s'; SET LOCAL lock_timeout='250ms'`); err != nil {
		t.Fatal(err)
	}
	return tx
}

func (f *totpAbortedDiscoveryFixture) list(tx pgx.Tx, after identity.CommandID, limit int) (UserAnonymizeTOTPAbortedEnrollmentOutputCandidates, error) {
	return f.coordinator.ListUserAnonymizeTOTPAbortedEnrollmentOutputCandidates(f.ctx, tx, f.scope, f.selection, after, limit, f.owner)
}

func (f *totpAbortedDiscoveryFixture) snapshot(t *testing.T, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}) string {
	t.Helper()
	var snapshot string
	if err := q.QueryRow(f.ctx, `SELECT jsonb_build_array(
 (SELECT jsonb_agg(to_jsonb(j) ORDER BY command_id) FROM identity.commands j),
 (SELECT jsonb_agg(to_jsonb(k) ORDER BY command_id) FROM identity.identity_command_id_claims k),
 (SELECT jsonb_agg(to_jsonb(m) ORDER BY command_id) FROM identity.request_key_mappings m),
 (SELECT jsonb_agg(to_jsonb(f) ORDER BY factor_id) FROM identity_mfa.totp_factors f),
 (SELECT jsonb_agg(to_jsonb(u) ORDER BY user_id) FROM identity.users u),
 (SELECT jsonb_agg(to_jsonb(a) ORDER BY cascade_id) FROM identity.user_anonymize_cascades a),
 (SELECT jsonb_agg(to_jsonb(c) ORDER BY ordinal) FROM identity.user_anonymize_consumers c))::text`).Scan(&snapshot); err != nil {
		t.Fatal("observe original custody and pending admission", err)
	}
	return snapshot
}

func assertTOTPAbortedDiscoveryUnknown(t *testing.T, got UserAnonymizeTOTPAbortedEnrollmentOutputCandidates, err error) {
	t.Helper()
	if err == nil || len(got.Originals) != 0 || got.NextAfter != "" || got.More || got.Held {
		t.Fatal("unknown attached-denied custody disclosed a partial page", got, err)
	}
}
