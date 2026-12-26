//go:build integration

package postgres

import (
	"encoding/base64"
	"encoding/binary"
	"slices"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

func TestModernPhoneResetSelectionNativeRecipientWindow(t *testing.T) {
	f := historicalPhoneRetirementNativeDatabaseWithPrepare(t, func(f historicalPhoneRetirementNativeFixture) {
		seedModernPhoneResetSelectionRows(t, f)
	})
	selected := *f.coordinator
	keys := *selected.requestKeys
	keys.PhonePasswordResetRequestPreparationProvenance = true
	selected.requestKeys = &keys
	begin := func() pgx.Tx {
		t.Helper()
		tx, err := f.pool.Raw().Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = rollbackPreparation(tx) })
		return tx
	}
	observe := func(after identity.CommandID, limit int) (UserAnonymizePhoneResetRequestModernInputPage, error) {
		t.Helper()
		tx := begin()
		defer func() { _ = rollbackPreparation(tx) }()
		return selected.ObserveUserAnonymizePhoneResetRequestModernInputs(f.ctx, tx, f.scope, f.selection, after, limit)
	}
	if got, err := observe("", 2); err == nil || got.Held || got.More || got.NextAfter != "" || len(got.Originals) != 0 {
		t.Fatal("missing recipient index must deny without result")
	}
	steps, err := (UserAnonymizePhoneResetRequestModernInputSelectionMigrationSource{
		Base: PhonePasswordResetRequestPreparationProvenanceMigrationSource{Version: 24, ValidationVersion: 25}, Version: 29,
	}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, steps[2].UpSQL()); err != nil {
		t.Fatal("install exact native recipient index", err)
	}
	for _, query := range []string{`VACUUM (ANALYZE) identity.request_key_mappings`, `VACUUM (ANALYZE) identity.identity_command_id_claims`} {
		if _, err := f.pool.Raw().Exec(f.ctx, query); err != nil {
			t.Fatal(err)
		}
	}
	key := func(n uint64) identity.CommandID {
		return identity.CommandID(base64.RawURLEncoding.EncodeToString(modernPhoneResetSelectionKey(n)))
	}
	first, err := observe("", 2)
	if err != nil || len(first.Originals) != 0 || !first.More || first.NextAfter != key(102) {
		t.Fatalf("claimed-only window did not move to raw inspected cursor: %+v %v", first, err)
	}
	second, err := observe(first.NextAfter, 2)
	if err != nil || !slices.Equal(second.Originals, []identity.CommandID{key(103), key(104)}) || !second.More || second.NextAfter != key(104) {
		t.Fatalf("second window did not return only matching subject candidates: %+v %v", second, err)
	}
	last, err := observe(key(3004), 2)
	if err != nil || len(last.Originals) != 0 || last.More || last.NextAfter != "" {
		t.Fatalf("end of native recipient range leaked another subject: %+v %v", last, err)
	}
	// Each plan mode runs with and without index-only scans, so the bound
	// cannot depend on whether VACUUM could mark the heap all-visible.
	for _, mode := range []string{"force_custom_plan", "force_generic_plan", "index-only-off/force_custom_plan", "index-only-off/force_generic_plan"} {
		tx := begin()
		indexOnly, cache := "on", mode
		if after, off := strings.CutPrefix(mode, "index-only-off/"); off {
			indexOnly, cache = "off", after
		}
		if _, err := tx.Exec(f.ctx, "SET LOCAL enable_indexonlyscan="+indexOnly+"; SET LOCAL plan_cache_mode="+cache+`; SET LOCAL statement_timeout='2s'`); err != nil {
			t.Fatal(err)
		}
		plan, raw, _, _, _ := probeHistoricalPhoneRetirementQuery(t, f.ctx, tx, observeModernPhoneResetInputsSQL,
			[]any{keys.Namespace, string(f.scope.TenantID), string(f.scope.UserID), []byte{}, 3})
		if !modernPhoneResetSelectionUsesBoundedIndexes(plan) || plan.Rows != 3 || plan.SharedHits+plan.SharedReads > 64 {
			t.Fatalf("%s did not page before probing global claims: %s", mode, raw)
		}
		if err := tx.Rollback(f.ctx); err != nil {
			t.Fatal(err)
		}
	}
	hold := begin()
	if _, err := hold.Exec(f.ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=2,privacy_epoch=3
 WHERE tenant_id=$1 AND user_id=$2`, string(f.scope.TenantID), string(f.scope.UserID)); err != nil {
		t.Fatal(err)
	}
	if _, err := hold.Exec(f.ctx, `DROP INDEX identity.request_key_mappings_phone_reset_modern_input`); err != nil {
		t.Fatal(err)
	}
	if got, err := selected.ObserveUserAnonymizePhoneResetRequestModernInputs(f.ctx, hold, f.scope, f.selection, "", 2); err != nil || !got.Held || got.More || len(got.Originals) != 0 {
		t.Fatalf("hold did not suppress selection even with missing storage: %+v %v", got, err)
	}
	if err := hold.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	foreign := f.scope
	foreign.UserID = "other-phone-recipient"
	tx := begin()
	defer func() { _ = rollbackPreparation(tx) }()
	if got, err := selected.ObserveUserAnonymizePhoneResetRequestModernInputs(f.ctx, tx, foreign, f.selection, "", 2); err == nil || got.More || len(got.Originals) != 0 {
		t.Fatal("another subject reused the current cascade selection")
	}
}

func modernPhoneResetSelectionKey(n uint64) []byte {
	var key [16]byte
	binary.BigEndian.PutUint64(key[8:], n)
	return key[:]
}

func seedModernPhoneResetSelectionRows(t *testing.T, f historicalPhoneRetirementNativeFixture) {
	t.Helper()
	// This native selector fixture stores opaque preparation rows through the
	// real immutable provenance guard; Password owns authentication of bytes.
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES($1,'other-phone-recipient','active',1)`, string(f.scope.TenantID)); err != nil {
		t.Fatal("seed another native recipient", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.request_key_mappings
 (namespace,tenant_id,actor_id,actor_kind,method,route_id,key_digest,command_id,fingerprint,fingerprint_key_version,safe_fields,
 request_preparation_identity,request_preparation_ciphertext,phone_reset_request_preparation_subject_id)
 SELECT $1,$2,'test-phone-initiator','service-account','POST','identity.phone.password-reset-request',decode(lpad(to_hex(n),64,'0'),'hex'),
 decode(lpad(to_hex(n),32,'0'),'hex'),decode(repeat('03',32),'hex'),1,decode('a0','hex'),$3,decode('0102','hex'),
 CASE WHEN n BETWEEN 101 AND 104 OR n BETWEEN 1800 AND 3004 THEN $4 ELSE 'other-phone-recipient' END
 FROM generate_series(1,6400) n`, f.coordinator.requestKeys.Namespace, string(f.scope.TenantID), phoneResetRequestInputIdentity[:], string(f.scope.UserID)); err != nil {
		t.Fatal("seed provenanced prepared inputs before pending scope", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(lpad(to_hex(n),32,'0'),'hex'),$1,'identity.phone.password-reset-request',decode(repeat('03',32),'hex'),1,decode('a0','hex')
 FROM generate_series(1,6400) n WHERE n NOT IN (103,104)`, string(f.scope.TenantID)); err != nil {
		t.Fatal("seed existing live claims for the populated range", err)
	}
	// Production-shaped density: one recipient's inputs are a small share of
	// all mappings, so a command_id scan with a filter costs what it reads
	// even when the heap is not all-visible and no index-only scan applies.
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.request_key_mappings
 (namespace,tenant_id,actor_id,actor_kind,method,route_id,key_digest,command_id,fingerprint,fingerprint_key_version,safe_fields)
 SELECT $1,'unrelated-tenant-'||(n%50),'test-phone-initiator','service-account','POST','identity.unrelated',decode(lpad(to_hex(n),64,'f'),'hex'),
 decode('02'||lpad(to_hex(n),30,'0'),'hex'),decode(repeat('03',32),'hex'),1,decode('a0','hex')
 FROM generate_series(1,60000) n`, f.coordinator.requestKeys.Namespace); err != nil {
		t.Fatal("seed unrelated tenant mappings", err)
	}
}

func modernPhoneResetSelectionUsesBoundedIndexes(node phonePreparationRootPlanNode) bool {
	var rangeIndex, claimIndex bool
	var visit func(phonePreparationRootPlanNode)
	visit = func(n phonePreparationRootPlanNode) {
		if n.Index == "request_key_mappings_phone_reset_modern_input" {
			rangeIndex = n.Rows == 3 && n.Loops == 1 && n.Removed == 0
		}
		if n.Index == "identity_command_id_claims_pkey" || n.Index == "identity_command_id_claims_command_id_tenant_id_purpose_key" {
			claimIndex = n.Condition == "(command_id = page.command_id)" && n.Rows <= 1 && n.Loops == 3 && n.Removed == 0
		}
		for _, child := range n.Plans {
			visit(child)
		}
	}
	visit(node)
	return rangeIndex && claimIndex
}
