//go:build integration

package mfapostgres

import (
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5/stdlib"
)

// Storage/migration proof only. These rows grant no OTP primary, factor or child
// authority; actual phone consumption and continuation atomicity are tested by
// the native phone consumer, not by inserting fixture command/scope records.
func TestPhoneOTPContinuationOriginMigrationPostgres(t *testing.T) {
	f := newSSOOIDCJITFactorMigrationFixture(t, phoneOTPContinuationBase())
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_mfa.factor_authorities(tenant_id,user_id,version,active_factors,initialized_command_id,initialized_purpose)
 VALUES('tenant-a','user-a',7,1,decode(repeat('01',16),'hex'),'identity.password.signup')`); err != nil {
		t.Fatal(err)
	}
	snapshot := func() string {
		t.Helper()
		var digest string
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT COALESCE(md5(jsonb_agg(to_jsonb(c) ORDER BY continuation_id)::text),'empty') FROM identity_mfa.continuations c`).Scan(&digest); err != nil {
			t.Fatal(err)
		}
		return digest
	}
	insert := func(purpose string, completed bool) error {
		t.Helper()
		command, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		child, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		raw := mustContinuationCommandBytes(string(command))
		if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES($1,'tenant-a',$2,decode(repeat('01',32),'hex'),1,decode('01','hex'))`, raw, purpose); err != nil {
			t.Fatal(err)
		}
		if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES($1,'tenant-a',$2)`, raw, purpose); err != nil {
			t.Fatal(err)
		}
		s, _ := continuationFixture(t).Bindings()
		s.ID, s.TenantID, s.SubjectID = mfa.ContinuationID(child), "tenant-a", "user-a"
		s.IssuedAt = time.Now().UTC().Truncate(time.Second)
		s.ExpiresAt, s.PrimaryProofExpiresAt = s.IssuedAt.Add(time.Minute), s.IssuedAt.Add(time.Minute)
		c, err := mfa.NewPartialAuthContinuation(s)
		if err != nil {
			t.Fatal(err)
		}
		wire, err := encodeContinuationScope(c)
		if err != nil {
			t.Fatal(err)
		}
		defer clear(wire)
		digest, _ := c.ScopeDigest()
		state, version, remaining := 1, 1, int32(s.MaxAttempts)
		if completed {
			state, version, remaining = 3, 2, remaining-1
		}
		_, err = f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_mfa.continuations
 (tenant_id,continuation_id,user_id,source_preauth_id,origin_command_id,origin_purpose,origin_fingerprint,origin_generation,scope_digest,original_scope,state,version,max_attempts,attempts_remaining,issued_at,expires_at)
 VALUES('tenant-a',$1,'user-a',$2,$3,$4,decode(repeat('01',32),'hex'),1,$5,$6,$7,$8,3,$9,$10,$11)`,
			string(child), string(s.SourcePreAuthID), raw, purpose, digest[:], wire, state, version, remaining, s.IssuedAt, s.ExpiresAt)
		return err
	}
	for _, purpose := range []string{"identity.magic-link.consume", "identity.password.signin"} {
		for _, completed := range []bool{false, true} {
			if err := insert(purpose, completed); err != nil {
				t.Fatal("existing origin fixture rejected", err)
			}
		}
	}
	before := snapshot()
	requireSSOOIDCJITFactorPostgresError(t, insert("identity.phone.signin", false), "23514", "continuations_origin_purpose_check")
	if snapshot() != before {
		t.Fatal("old purpose denial changed retained rows")
	}
	history, err := (PhoneOTPContinuationMigrationSource{Base: phoneOTPContinuationBase(), Version: 8, ValidationVersion: 9}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	stages := history[len(history)-2:]
	db := stdlib.OpenDBFromPool(f.pool.Raw())
	defer db.Close()
	backend, err := migrationpg.New(db)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(trustedDeviceRevokeStorageHistory(stages[:1]), backend)
	if err != nil {
		t.Fatal(err)
	}
	if result, err := runner.Up(f.ctx); err != nil || len(result.Records()) != 1 {
		t.Fatal("native phone-OTP origin expansion failed", err)
	}
	var validated bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT convalidated FROM pg_constraint WHERE conrelid='identity_mfa.continuations'::regclass AND conname='continuations_origin_purpose_phone_otp_v1'`).Scan(&validated); err != nil || validated {
		t.Fatal("expansion silently performed validation", err)
	}
	if snapshot() != before {
		t.Fatal("expansion changed original pending/terminal rows")
	}
	if err := insert("identity.phone.signin", false); err != nil {
		t.Fatal("selected new phone-OTP origin rejected", err)
	}
	requireSSOOIDCJITFactorPostgresError(t, insert("identity.unsupported", false), "23514", "continuations_origin_purpose_phone_otp_v1")
	afterExpansion := snapshot()
	runner, err = migrations.NewRunner(trustedDeviceRevokeStorageHistory(stages), backend)
	if err != nil {
		t.Fatal(err)
	}
	if result, err := runner.Up(f.ctx); err != nil || len(result.Records()) != 1 {
		t.Fatal("separate native origin validation failed", err)
	}
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT convalidated FROM pg_constraint WHERE conrelid='identity_mfa.continuations'::regclass AND conname='continuations_origin_purpose_phone_otp_v1'`).Scan(&validated); err != nil || !validated {
		t.Fatal("native origin constraint remains unvalidated", err)
	}
	if result, err := runner.Up(f.ctx); err != nil || len(result.Records()) != 0 || snapshot() != afterExpansion {
		t.Fatal("validation/replay changed original scopes or reset state", err)
	}
}
