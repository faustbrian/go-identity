//go:build integration

package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"testing"
	"time"
)

// oneTapGrantErasureAcrossClocks seeds a One Tap callback grant whose
// issued_at, an issuance-clock stamp, leads clock_timestamp() by lead, then
// runs erase, one of the erasure statements, at oneTapGrantEraseInstant. The
// grant must erase, the stored erased_at must satisfy erased_at>=issued_at,
// and the stamp must still lead the database clock when checked.
func oneTapGrantErasureAcrossClocks(t *testing.T, erase func(schema string) string, lead time.Duration) {
	t.Helper()
	ctx, pool, config, _ := oneTapStartIntegrationFixture(t)
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		_ = tx.Rollback(cleanup)
	}()
	tenant := string(config.TenantID)
	flow := bytes.Repeat([]byte{7}, 16)
	command := bytes.Repeat([]byte{8}, 16)
	body := []byte("sealed-onetap-grant")
	digest := sha256.Sum256(body)
	for _, seed := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) VALUES($1,$2,$3,$4,1,decode('01','hex'))`, []any{command, tenant, oneTapStartOperationID, bytes.Repeat([]byte{9}, 32)}},
		{`INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES($1,$2,$3)`, []any{command, tenant, oneTapStartOperationID}},
	} {
		if _, err := tx.Exec(ctx, seed.sql, seed.args...); err != nil {
			t.Fatal("seed original command", err)
		}
	}
	var database time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&database); err != nil {
		t.Fatal(err)
	}
	issued := database.UTC().Add(lead).Truncate(time.Microsecond)
	expires := issued.Add(5 * time.Minute)
	if _, err := tx.Exec(ctx, `INSERT INTO `+rpQuotedSchema(config.Schema)+`.onetap_callback_grants
 (tenant_id,flow_id,origin_command_id,origin_operation,issued_at,expires_at,proof_ciphertext) VALUES($1,$2,$3,$4,$5,$6,$7)`,
		tenant, flow, command, oneTapStartOperationID, issued, expires, body); err != nil {
		t.Fatal("seed leading grant", err)
	}
	at, err := oneTapGrantEraseInstant(database, issued)
	if err != nil {
		t.Fatal("erasure instant refused a lead within identity.MaximumStampLead", lead, err)
	}
	tag, err := tx.Exec(ctx, erase(config.Schema), tenant, flow, command, oneTapStartOperationID, issued, expires, digest[:], at)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("erasure refused an issuance stamp leading clock_timestamp()", tag.RowsAffected(), err)
	}
	var stillLeads, ordered bool
	if err := tx.QueryRow(ctx, `SELECT issued_at>clock_timestamp(),erased_at>=issued_at AND proof_ciphertext IS NULL FROM `+rpQuotedSchema(config.Schema)+`.onetap_callback_grants WHERE tenant_id=$1 AND flow_id=$2`, tenant, flow).Scan(&stillLeads, &ordered); err != nil || !ordered {
		t.Fatal("erased grant violates its stored order", err)
	}
	if !stillLeads {
		t.Fatal("issuance stamp no longer led clock_timestamp(); the case did not prove a lead", lead)
	}
}

// Source-authorized One Tap retirement erases the grant on database time
// while the issuance clock stamped issued_at, here 2s ahead.
func TestOneTapRetirementErasureAdmitsAnIssuanceStampLeadingTheDatabase(t *testing.T) {
	oneTapGrantErasureAcrossClocks(t, oneTapRetirementEraseSQL, 2*time.Second)
}
