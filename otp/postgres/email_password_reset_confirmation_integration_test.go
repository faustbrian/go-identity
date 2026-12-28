//go:build integration

package postgres

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
)

// Storage/mapping component proof only. This seeds retained committed history;
// it does not open Kernel gates, issue a challenge, compare a code, consume a
// capability or replace a password. Current primary admission belongs to the
// password-owned compound execution, not this source-history reader.
func TestEmailOTPResetConfirmationReadsOnlyOriginalCommittedChallenge(t *testing.T) {
	fixture := newEmailOTPResetConfirmationFixture(t)
	ctx, db, _ := otpDatabase(t)
	history, err := (MigrationSource{Schema: "otp_store", Version: 100}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, migration := range history {
		if _, err := db.Exec(ctx, migration.UpSQL()); err != nil {
			t.Fatal(err)
		}
	}
	pool, err := database.New(ctx, database.Config{DSN: os.Getenv("IDENTITY_OTP_POSTGRES_TEST_DSN"), Configure: func(config *database.PoolConfig) error { config.ConnConfig.Database = db.Config().Database; return nil }})
	if err != nil {
		t.Fatal(err)
	}
	if err := kernel.ResolveIssuancePrivacy(ctx, pool); err != nil {
		t.Fatal("resolve issuance privacy", err)
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if err := pool.Close(cleanup); err != nil {
			t.Error(err)
		}
	})
	prepared := fixture.prepared
	source := prepared.state()
	issued, err := source.custody.challenge.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	profile, checks, err := issued.Policy.Bindings()
	if err != nil || profile.Purpose != otp.PurposePasswordReset || profile.Replacement != otp.ReplacePrevious || issued.State != otp.ChallengeIssued {
		t.Fatal("seed must retain the actual selected issued profile", err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO otp_store.digest_keys VALUES($1,'hmac-sha256-v1')`, int64(issued.Digest.KeyVersion)); err != nil {
		t.Fatal(err)
	}
	continuation, err := issued.Continuation.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	scope, err := issued.Continuation.DigestScope()
	if err != nil {
		t.Fatal(err)
	}
	digest, err := source.phase.store.codec.verifier.ScopeDigest(scope, issued.Digest.KeyVersion)
	if err != nil {
		t.Fatal(err)
	}
	id, canonical := ownershipID(string(source.input.binding.CommandID))
	if !canonical {
		t.Fatal("fixture source is not canonical")
	}
	fingerprint := bytes.Repeat([]byte{77}, 32)
	if _, err := db.Exec(ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) VALUES($1,$2,$3,$4,1,$5)`, id, string(source.input.binding.TenantID), source.input.binding.OperationID, fingerprint, []byte{1}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES($1,$2,$3)`, id, string(source.input.binding.TenantID), source.input.binding.OperationID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `WITH instant AS MATERIALIZED(SELECT clock_timestamp() AS now) UPDATE identity.commands SET state='committed',generation=1,attempt=1,lease_owner=$2,lease_until=instant.now,heartbeat_at=instant.now,created_at=instant.now,updated_at=instant.now,result_version=1,terminal_class='committed',result=$2,terminal_at=instant.now FROM instant WHERE command_id=$1`, id, bytes.Repeat([]byte{77}, 16)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO otp_store.challenges(tenant_id,challenge_id,subject_id,purpose,issue_command_id,issue_command_purpose,issue_fingerprint,digest_key_version,code_digest,scope_digest,policy_version,scope_generation,alphabet,code_length,ttl_us,resend_interval_us,maximum_sends,attempt_limit,replacement,checks_enabled,check_limit,lockout_us,issued_at,expires_at,state,version) VALUES($1,$2,$3,'password-reset',$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,'replace',$18,$19,$20,$21,$22,'issued',$23)`,
		string(source.input.binding.TenantID), continuation.Scope.ChallengeID, continuation.Scope.SubjectID, id, source.input.binding.OperationID, fingerprint, int64(issued.Digest.KeyVersion), issued.Digest.Value[:], digest.Value[:], strconv.FormatUint(continuation.Scope.PolicyVersion, 10), strconv.FormatUint(continuation.Scope.Generation, 10), profile.Alphabet, profile.Length, profile.TTL.Microseconds(), profile.ResendInterval.Microseconds(), int64(profile.MaximumSends), int64(profile.Attempts), checks.Enabled, int64(checks.MaximumChecks), checks.LockoutAfter.Microseconds(), issued.IssuedAt, issued.ExpiresAt, strconv.FormatUint(issued.Version, 10)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
SELECT decode(lpad(to_hex(n),32,'0'),'hex'),$1,$2,decode(repeat(md5(n::text),2),'hex'),1,$3 FROM generate_series(1,1000) n`, string(source.input.binding.TenantID), source.input.binding.OperationID, []byte{1}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO identity.commands(command_id,tenant_id,purpose) SELECT decode(lpad(to_hex(n),32,'0'),'hex'),$1,$2 FROM generate_series(1,1000) n`, string(source.input.binding.TenantID), source.input.binding.OperationID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO otp_store.challenges(tenant_id,challenge_id,subject_id,purpose,issue_command_id,issue_command_purpose,issue_fingerprint,digest_key_version,code_digest,scope_digest,policy_version,scope_generation,alphabet,code_length,ttl_us,resend_interval_us,maximum_sends,attempt_limit,replacement,checks_enabled,check_limit,lockout_us,issued_at,expires_at,state,version)
SELECT tenant_id,'decoy-'||n,subject_id,purpose,decode(lpad(to_hex(n),32,'0'),'hex'),issue_command_purpose,decode(repeat(md5(n::text),2),'hex'),digest_key_version,code_digest,decode(repeat(md5(n::text),2),'hex'),policy_version,scope_generation,alphabet,code_length,ttl_us,resend_interval_us,maximum_sends,attempt_limit,replacement,checks_enabled,check_limit,lockout_us,issued_at,expires_at,state,version FROM otp_store.challenges CROSS JOIN generate_series(1,1000) n`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `ANALYZE otp_store.challenges; ANALYZE identity.commands`); err != nil {
		t.Fatal(err)
	}
	measureSource := func(outcome string) {
		t.Helper()
		for sample := 1; sample <= 5; sample++ {
			rows, err := db.Query(ctx, "EXPLAIN (ANALYZE, BUFFERS) "+emailOTPResetChallengeVersionQuery("otp_store"), string(source.input.binding.TenantID), string(source.input.binding.CommandID), int64(issued.Digest.KeyVersion), digest.Value[:], id, source.input.binding.OperationID, issued.IssuedAt, issued.ExpiresAt)
			if err != nil {
				t.Fatal(err)
			}
			var explained strings.Builder
			for rows.Next() {
				var line string
				if err := rows.Scan(&line); err != nil {
					rows.Close()
					t.Fatal(err)
				}
				explained.WriteString(line + "\n")
			}
			err = rows.Err()
			rows.Close()
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("original-source %s sample %d/5 with 1,001 challenge/command rows:\n%s", outcome, sample, explained.String())
			if strings.Contains(explained.String(), "Seq Scan on challenges") {
				t.Fatal("source lookup scanned challenge history")
			}
		}
	}
	measureSource("committed")
	mapped, plan, err := prepared.PrepareConfirmation(ctx, pool, fixture.input, fixture.attemptKeyVersion, fixture.authority)
	if err != nil || plan.ExpectedVersion != issued.Version || plan.DigestKeyVersion != issued.Digest.KeyVersion || plan.ChallengeID != string(source.input.binding.CommandID) || plan.Mode != kernel.OTPConsume {
		t.Fatal("original committed challenge not mapped", err)
	}
	if _, _, _, _, present := mapped.OTPPasswordResetInputCustody(); !present {
		t.Fatal("compound original inputs lost")
	}
	if _, err := db.Exec(ctx, `UPDATE identity.commands SET state='aborted',terminal_class='denied' WHERE command_id=$1`, id); err != nil {
		t.Fatal(err)
	}
	if _, _, err := prepared.PrepareConfirmation(ctx, pool, fixture.input, fixture.attemptKeyVersion, fixture.authority); !errors.Is(err, identity.ForbiddenError{}) {
		t.Fatalf("denied original command admitted: %v", err)
	}
	measureSource("denied-source/no-match")
}
