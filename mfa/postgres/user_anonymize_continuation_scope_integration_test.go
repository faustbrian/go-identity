//go:build integration

package mfapostgres

import (
	"encoding/base64"
	"testing"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestUserAnonymizeContinuationOriginalScopeStorage(t *testing.T) {
	base := ContinuationMigrationSource{
		Base: MigrationSource{Version: 1}, Version: 2,
	}
	f := newSSOOIDCJITFactorMigrationFixture(t, base)
	user, signup := f.prepare(t, "identity.password.signup")
	parent := insertUserAnonymizeTOTPVerificationJournal(t, f, "identity.magic-link.consume")
	spec, err := continuationFixture(t).Bindings()
	if err != nil {
		t.Fatal(err)
	}
	spec.TenantID, spec.SubjectID = "tenant-a", identity.SubjectID(user)
	original, err := mfa.NewPartialAuthContinuation(spec)
	if err != nil {
		t.Fatal("construct native initial scope", err)
	}
	wire, err := encodeContinuationScope(original)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wire)
	digest, err := original.ScopeDigest()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_mfa.factor_authorities
 (tenant_id,user_id,version,active_factors,initialized_command_id,initialized_purpose)
 VALUES('tenant-a',$1,7,0,$2,'identity.password.signup')`, user, signup); err != nil {
		t.Fatal("insert native factor root", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_mfa.continuations
 (tenant_id,user_id,continuation_id,source_preauth_id,origin_command_id,origin_purpose,origin_fingerprint,
  origin_generation,scope_digest,original_scope,state,version,max_attempts,attempts_remaining,issued_at,expires_at)
 VALUES('tenant-a',$1,$2,$3,$4,'identity.magic-link.consume',decode(repeat('01',32),'hex'),1,$5,$6,3,2,3,2,$7,$8)`,
		user, string(spec.ID), string(spec.SourcePreAuthID), parent, digest[:], wire, spec.IssuedAt, spec.ExpiresAt); err != nil {
		t.Fatal("insert canonical consumed continuation with a retained committed original", err)
	}
	var beforeBytes, before string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT encode(sha256(original_scope),'hex'),
 (to_jsonb(c)-'original_scope')::text FROM identity_mfa.continuations c WHERE continuation_id=$1`,
		string(spec.ID)).Scan(&beforeBytes, &before); err != nil {
		t.Fatal(err)
	}
	source := UserAnonymizeContinuationScopeMigrationSource{Base: base, Version: 3, IndexVersion: 4}
	history, err := source.Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range history[2:] {
		f.apply(t, step)
	}
	var current string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT encode(sha256(original_scope),'hex') FROM identity_mfa.continuations
 WHERE continuation_id=$1`, string(spec.ID)).Scan(&current); err != nil || current != beforeBytes {
		t.Fatal("populated expansion changed original continuation scope", err)
	}
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(f.ctx)
	// This is a storage witness. Consumer admission must be proven separately
	// by calling the public page on an original committed cascade.
	scope := kernel.UserAnonymizeCascadeScope{TenantID: "tenant-a", UserID: identity.UserID(user),
		CascadeID: identity.CascadeID(spec.SourcePreAuthID), Generation: 1}
	result, err := eraseUserAnonymizeContinuationScopes(f.ctx, tx, scope, UserAnonymizeContinuationScopePage{Limit: 1})
	if err != nil || result != (UserAnonymizeContinuationScopePageResult{NextAfter: spec.ID, Erased: 1}) {
		t.Fatal("private scope must be disposable without deleting its original continuation", err)
	}
	var disposed bool
	if err := tx.QueryRow(f.ctx, `SELECT original_scope IS NULL AND scope_erased_cascade_id=$1
 AND scope_erased_generation=1 AND scope_erased_primary_digest IS NULL,
 (to_jsonb(c)-ARRAY['original_scope','scope_erased_cascade_id','scope_erased_generation','scope_erased_primary_digest'])::text
 FROM identity_mfa.continuations c WHERE continuation_id=$2`, string(scope.CascadeID), string(spec.ID)).Scan(&disposed, &current); err != nil || !disposed || current != before {
		t.Fatal("disposal removed or changed original lineage or attempt history", err)
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	for _, change := range []string{
		`UPDATE identity_mfa.continuations SET original_scope=decode('01','hex') WHERE continuation_id=$1`,
		`UPDATE identity_mfa.continuations SET attempts_remaining=0 WHERE continuation_id=$1`,
		`DELETE FROM identity_mfa.continuations WHERE continuation_id=$1`,
	} {
		if _, err := f.pool.Raw().Exec(f.ctx, change, string(spec.ID)); err == nil {
			t.Fatal("disposed record was not immutable")
		}
	}
}

// An OAuth MFA continuation's origin is the identity/oauth signin that ended
// through the refusal terminal, never a committed one, yet anonymization must
// still erase its original scope: the erasure page admits exactly that origin
// and erases the row, keeping its lineage.
func TestUserAnonymizeContinuationScopeErasesOAuthContinuation(t *testing.T) {
	base := OAuthContinuationMigrationSource{Base: ContinuationMigrationSource{Base: MigrationSource{Version: 1}, Version: 2}, Version: 3, ValidationVersion: 4}
	f := newSSOOIDCJITFactorMigrationFixture(t, base)
	user, signup := f.prepare(t, "identity.password.signup")
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	origin, _ := base64.RawURLEncoding.DecodeString(string(id))
	for _, statement := range []string{
		`INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) VALUES($1,'tenant-a','identity.oauth.callback',decode(repeat('01',32),'hex'),1,decode('01','hex'))`,
		`INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES($1,'tenant-a','identity.oauth.callback')`,
		`UPDATE identity.commands SET state='aborted',generation=1,attempt=1,lease_owner=decode(repeat('01',16),'hex'),lease_until=now(),heartbeat_at=now(),created_at=now(),updated_at=now(),
 result_version=1,terminal_class='denied',result=decode('01','hex'),terminal_at=now(),preparation_profile=1,preparation_started_generation=1,preparation_ciphertext=decode('01','hex'),preparation_ciphertext_generation=1 WHERE command_id=$1`,
	} {
		if _, err := f.pool.Raw().Exec(f.ctx, statement, origin); err != nil {
			t.Fatal("insert the OAuth refusal-terminal signin", err)
		}
	}
	spec, err := continuationFixture(t).Bindings()
	if err != nil {
		t.Fatal(err)
	}
	spec.TenantID, spec.SubjectID = "tenant-a", identity.SubjectID(user)
	spec.OAuthCommandID, spec.PrimaryProofID = id, auth.ProofID(id)
	original, err := mfa.NewPartialAuthContinuation(spec)
	if err != nil {
		t.Fatal("construct the OAuth continuation scope", err)
	}
	wire, err := encodeContinuationScope(original)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wire)
	digest, err := original.ScopeDigest()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_mfa.factor_authorities
 (tenant_id,user_id,version,active_factors,initialized_command_id,initialized_purpose)
 VALUES('tenant-a',$1,7,0,$2,'identity.password.signup')`, user, signup); err != nil {
		t.Fatal("insert native factor root", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_mfa.continuations
 (tenant_id,user_id,continuation_id,source_preauth_id,origin_command_id,origin_purpose,origin_fingerprint,
  origin_generation,scope_digest,original_scope,state,version,max_attempts,attempts_remaining,issued_at,expires_at)
 VALUES('tenant-a',$1,$2,$3,$4,'identity.oauth.callback',decode(repeat('01',32),'hex'),1,$5,$6,3,2,3,2,$7,$8)`,
		user, string(spec.ID), string(spec.SourcePreAuthID), origin, digest[:], wire, spec.IssuedAt, spec.ExpiresAt); err != nil {
		t.Fatal("insert the OAuth continuation", err)
	}
	baseHistory, err := base.Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	history, err := (UserAnonymizeContinuationScopeMigrationSource{Base: base, Version: 5, IndexVersion: 6}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range history[len(baseHistory):] {
		f.apply(t, step)
	}
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(f.ctx)
	scope := kernel.UserAnonymizeCascadeScope{TenantID: "tenant-a", UserID: identity.UserID(user), CascadeID: identity.CascadeID(spec.SourcePreAuthID), Generation: 1}
	result, err := eraseUserAnonymizeContinuationScopes(f.ctx, tx, scope, UserAnonymizeContinuationScopePage{Limit: 1})
	if err != nil || result != (UserAnonymizeContinuationScopePageResult{NextAfter: spec.ID, Erased: 1}) {
		t.Fatal("the OAuth continuation's scope was not erased", result, err)
	}
	var erased bool
	if err := tx.QueryRow(f.ctx, `SELECT original_scope IS NULL AND scope_erased_cascade_id=$1 AND scope_erased_generation=1
 FROM identity_mfa.continuations WHERE continuation_id=$2`, string(scope.CascadeID), string(spec.ID)).Scan(&erased); err != nil || !erased {
		t.Fatal("the OAuth continuation row was not erased", err)
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
}
