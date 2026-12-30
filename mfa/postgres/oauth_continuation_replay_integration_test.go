//go:build integration

package mfapostgres

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
)

// A replayed OAuth MFA challenge reads the methods sealed into the
// continuation its signin's challenge created. A scope naming another signin,
// tenant or continuation than its row, a missing row, and an anonymized
// (erased) scope are all refused.
func testOAuthContinuationReplayPostgres(t *testing.T, ctx context.Context, pool *database.Pool) {
	var base migrations.Source = ContinuationMigrationSource{Base: MigrationSource{Version: 1}, Version: 2}
	history, err := (OAuthContinuationMigrationSource{Base: base, Version: 3, ValidationVersion: 4}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range history[1:] { // Factor authority is already installed by the enclosing fixture.
		if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("actual predecessor migration failed", step.Name(), err)
		}
	}
	t.Cleanup(func() {
		if _, err := pool.Raw().Exec(context.Background(), `DROP TABLE identity_mfa.continuations`); err != nil {
			t.Error("owned continuation table cleanup failed", err)
		}
	})
	remember, err := session.NewRememberPolicy(session.RememberPolicySpec{Choice: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: 30 * time.Minute, RefreshAfter: 5 * time.Minute, FreshFor: 15 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	// Signin IDs (0x71..0x76) are unique to this subtest in the shared
	// fixture; the seeded rows are still removed afterwards.
	var seeded [][]byte
	t.Cleanup(func() {
		for _, statement := range []string{`DELETE FROM identity_mfa.continuations WHERE origin_command_id = ANY($1)`, `DELETE FROM identity.commands WHERE command_id = ANY($1)`, `DELETE FROM identity.identity_command_id_claims WHERE command_id = ANY($1)`} {
			if _, err := pool.Raw().Exec(context.Background(), statement, seeded); err != nil {
				t.Error("seeded OAuth signin cleanup failed", err)
			}
		}
	})
	seed := func(signin, scopeSignin identity.CommandID, scopeTenant identity.TenantID, row, scopeID string) {
		t.Helper()
		raw := mustContinuationCommandBytes(string(signin))
		seeded = append(seeded, raw)
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) VALUES($1,'tenant-a',$2,decode(repeat('01',32),'hex'),1,decode('01','hex'))`, raw, oauthSigninPurpose); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES($1,'tenant-a',$2)`, raw, oauthSigninPurpose); err != nil {
			t.Fatal(err)
		}
		continuation, err := mfa.NewPartialAuthContinuation(mfa.ContinuationSpec{ID: mfa.ContinuationID(scopeID), PrimaryProofID: auth.ProofID(scopeSignin), PrimaryProofDigest: [32]byte{3}, PrimaryProofExpiresAt: now.Add(time.Minute), OAuthCommandID: scopeSignin,
			TenantID: scopeTenant, SubjectID: "user-a", SourcePreAuthID: "AQEBAQEBAQEBAQEBAQEBAQ", Origin: "https://app.test", AllowedMethods: []string{"recovery-code", "totp"},
			PolicyVersion: 1, FactorVersion: 1, RememberPolicy: remember, Purpose: "identity.mfa.complete", Audience: "identity", IssuedAt: now, ExpiresAt: now.Add(time.Minute), MaxAttempts: 3, AttemptsRemaining: 3, State: mfa.Pending, Version: 1,
			OAuthCredential: mfa.OAuthCredentialBinding{CredentialID: "credential-a", CredentialVersion: 1, UserAuthorityVersion: 1, IdentifierAuthorityVersion: 1, CredentialAuthorityVersion: 1, GlobalAuthorityVersion: 1, TenantAuthorityVersion: 1}})
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := encodeContinuationScope(continuation)
		if err != nil {
			t.Fatal(err)
		}
		digest, err := continuation.ScopeDigest()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity_mfa.continuations(tenant_id,continuation_id,user_id,source_preauth_id,origin_command_id,origin_purpose,origin_fingerprint,origin_generation,scope_digest,original_scope,state,version,max_attempts,attempts_remaining,issued_at,expires_at) VALUES('tenant-a',$1,'user-a','AQEBAQEBAQEBAQEBAQEBAQ',$2,$3,decode(repeat('01',32),'hex'),1,$4,$5,1,1,3,3,$6,$7)`, row, raw, oauthSigninPurpose, digest[:], encoded, now, now.Add(time.Minute)); err != nil {
			t.Fatal("seed OAuth continuation", err)
		}
	}
	read := func(signin identity.CommandID) (OAuthContinuationReplay, error) {
		return ReadOAuthContinuationReplay(ctx, pool, "tenant-a", signin, time.Second)
	}
	seed("cXFxcXFxcXFxcXFxcXFxcQ", "cXFxcXFxcXFxcXFxcXFxcQ", "tenant-a", "CgoKCgoKCgoKCgoKCgoKCg", "CgoKCgoKCgoKCgoKCgoKCg")
	got, err := read("cXFxcXFxcXFxcXFxcXFxcQ")
	if err != nil || got.ContinuationID != "CgoKCgoKCgoKCgoKCgoKCg" || !got.ExpiresAt.Equal(now.Add(time.Minute)) || !slices.Equal(got.Methods, []string{"recovery-code", "totp"}) {
		t.Fatal("replay did not read the sealed continuation", got, err)
	}
	refused := func(name string, err error) {
		t.Helper()
		if !errors.As(err, new(identity.ForbiddenError)) {
			t.Fatal("replay admitted", name, err)
		}
	}
	_, err = read("dnZ2dnZ2dnZ2dnZ2dnZ2dg")
	refused("a signin without a continuation", err)
	_, err = ReadOAuthContinuationReplay(ctx, pool, "tenant-b", "cXFxcXFxcXFxcXFxcXFxcQ", time.Second)
	refused("another tenant", err)
	seed("cnJycnJycnJycnJycnJycg", "c3Nzc3Nzc3Nzc3Nzc3Nzcw", "tenant-a", "CwsLCwsLCwsLCwsLCwsLCw", "CwsLCwsLCwsLCwsLCwsLCw")
	_, err = read("cnJycnJycnJycnJycnJycg")
	refused("a scope naming another signin", err)
	seed("dHR0dHR0dHR0dHR0dHR0dA", "dHR0dHR0dHR0dHR0dHR0dA", "tenant-b", "DAwMDAwMDAwMDAwMDAwMDA", "DAwMDAwMDAwMDAwMDAwMDA")
	_, err = read("dHR0dHR0dHR0dHR0dHR0dA")
	refused("a scope naming another tenant", err)
	seed("dXV1dXV1dXV1dXV1dXV1dQ", "dXV1dXV1dXV1dXV1dXV1dQ", "tenant-a", "DQ0NDQ0NDQ0NDQ0NDQ0NDQ", "Dg4ODg4ODg4ODg4ODg4ODg")
	_, err = read("dXV1dXV1dXV1dXV1dXV1dQ")
	refused("a scope naming another continuation", err)
	// User anonymization erases the original scope; the replay refuses.
	if _, err := pool.Raw().Exec(ctx, `ALTER TABLE identity_mfa.continuations ALTER COLUMN original_scope DROP NOT NULL, DROP CONSTRAINT continuations_original_scope_check`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity_mfa.continuations SET original_scope=NULL WHERE continuation_id='CgoKCgoKCgoKCgoKCgoKCg'`); err != nil {
		t.Fatal(err)
	}
	_, err = read("cXFxcXFxcXFxcXFxcXFxcQ")
	refused("an anonymized scope", err)
}
