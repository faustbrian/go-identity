//go:build integration

package postgres

import (
	"context"
	"errors"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// A password MFA record carries the primary proof's application-clock
// IssuedAt and the factor's database-clock VerifiedAt. The installed record
// CHECK orders them exactly, so a proof leading VerifiedAt by 100ms fails the
// insert the Go owners admit. After the three clock-lead stages the same row
// stores, while a proof leading by more than identity.MaximumStampLead is
// still refused.
func TestMFAClockLeadMigrationAdmitsBoundedProofLeadPostgres(t *testing.T) {
	for _, tc := range []struct {
		previous string
		extra    func(schema string) []migrations.Source
	}{
		{"session_record_binding_v7", func(string) []migrations.Source { return nil }},
		{"session_record_binding_v9", func(schema string) []migrations.Source {
			return []migrations.Source{MFARecoveryMigrationSource{Schema: schema, Version: 40}, MFAOTPRecordMigrationSource{Schema: schema, Version: 41}}
		}},
		{"session_record_binding_passkey_mfa_v1", func(schema string) []migrations.Source {
			return []migrations.Source{MFARecoveryMigrationSource{Schema: schema, Version: 40}, MFAOTPRecordMigrationSource{Schema: schema, Version: 41}, PasskeyMFAMigrationSource{Schema: schema, Version: 42, PreviousConstraint: "session_record_binding_v9"}}
		}},
		{"session_record_binding_trusted_device_v1", func(schema string) []migrations.Source {
			return []migrations.Source{MFARecoveryMigrationSource{Schema: schema, Version: 40}, MFAOTPRecordMigrationSource{Schema: schema, Version: 41}, PasskeyMFAMigrationSource{Schema: schema, Version: 42, PreviousConstraint: "session_record_binding_v9"}, TrustedDeviceRecordMigrationSource{Schema: schema, Version: 43, PreviousConstraint: "session_record_binding_passkey_mfa_v1"}}
		}},
	} {
		t.Run(tc.previous, func(t *testing.T) { testMFAClockLeadMigration(t, tc.previous, tc.extra) })
	}
}

func testMFAClockLeadMigration(t *testing.T, previous string, extra func(string) []migrations.Source) {
	ctx, pool, _ := anonymousSessionDatabase(t)
	const schema = "clock_lead"
	apply := func(source migrations.Source) {
		t.Helper()
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range history {
			if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("install", step.Name(), err)
			}
		}
	}
	for _, source := range []migrations.Source{
		IssueMigrationSource{Base: RevocationMigrationSource{Base: MigrationSource{Schema: schema, Version: 20}, Version: 21}, Version: 22},
		CSRFMigrationSource{Schema: schema, Version: 23},
		OTPMigrationSource{Schema: schema, Version: 24},
		CredentialContinuationMigrationSource{Schema: schema, Version: 25},
		MagicLinkMigrationSource{Schema: schema, Version: 26},
		MFAMigrationSource{Schema: schema, Version: 27},
		PasswordMFAMigrationSource{Schema: schema, Version: 28},
	} {
		apply(source)
	}
	for _, source := range extra(schema) {
		apply(source)
	}
	record, s, err := passwordMFARecordWithLeadingProof(t, 100*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	wire, expiry, err := encodeRecord(record)
	if err != nil {
		t.Fatal(err)
	}
	probe := func(name string) string {
		t.Helper()
		if _, err := pool.Raw().Exec(ctx, `CREATE TABLE public.`+name+` (LIKE `+pgx.Identifier{schema}.Sanitize()+`.sessions INCLUDING CONSTRAINTS)`); err != nil {
			t.Fatal(err)
		}
		return `INSERT INTO public.` + name + `(tenant_id,session_id,user_id,family_id,version,family_version,state,digest_version,digest,expires_at,record) VALUES($1,$2,$3,$4,$5::numeric,$6::numeric,'active',$7,$8,$9,$10::jsonb)`
	}
	insert := func(ctx context.Context, sql string, payload string) error {
		_, err := pool.Raw().Exec(ctx, sql, string(s.TenantID), s.SessionID, string(s.UserID), s.FamilyID, strconv.FormatUint(s.Version, 10), strconv.FormatUint(s.FamilyVersion, 10), int64(s.Lookup.KeyVersion), s.Lookup.Sum[:], expiry, payload)
		return err
	}
	checkViolation := func(err error) bool {
		var pgErr *pgconn.PgError
		return errors.As(err, &pgErr) && pgErr.Code == "23514"
	}
	// The factor's application-clock ValidUntil ceiling leading the
	// database-clock VerifiedAt+5m by 100ms, with no proof lead.
	verified := s.LastActivityAt
	ceiling := func(lead time.Duration) string {
		t.Helper()
		at := verified.Add(5*time.Minute + lead).UTC().Format(time.RFC3339Nano)
		var out string
		if err := pool.Raw().QueryRow(ctx, `SELECT jsonb_set(jsonb_set(jsonb_set($1::jsonb,'{Authentication,Proof,IssuedAt}',to_jsonb($2::text)),'{MFA,ValidUntil}',to_jsonb($3::text)),'{Authentication,Proof,ExpiresAt}',to_jsonb($3::text))::text`, string(wire), verified.UTC().Format(time.RFC3339Nano), at).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	before := probe("clock_lead_before")
	if err := insert(ctx, before, string(wire)); !checkViolation(err) {
		t.Fatal("predecessor CHECK admitted a proof leading VerifiedAt; the test no longer reaches the cross-clock clause", err)
	}
	if err := insert(ctx, before, ceiling(100*time.Millisecond)); !checkViolation(err) {
		t.Fatal("predecessor CHECK admitted a ValidUntil leading VerifiedAt+5m; the test no longer reaches the ceiling clause", err)
	}
	if err := insert(ctx, before, ceiling(0)); err != nil {
		t.Fatal("ceiling fixture is invalid apart from the lead", err)
	}
	if _, err := pool.Raw().Exec(ctx, `TRUNCATE public.clock_lead_before`); err != nil {
		t.Fatal(err)
	}
	apply(MFAClockLeadMigrationSource{Schema: schema, Version: 50, PreviousConstraint: previous})
	var remaining int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM pg_catalog.pg_constraint WHERE conrelid=$1::regclass AND conname IN ($2,'session_record_binding_clock_lead_v1') AND convalidated`, schema+".sessions", previous).Scan(&remaining); err != nil || remaining != 1 {
		t.Fatal("cutover did not leave exactly the validated replacement", remaining, err)
	}
	after := probe("clock_lead_after")
	if err := insert(ctx, after, string(wire)); err != nil {
		t.Fatal("replacement refused a proof leading VerifiedAt by 100ms", err)
	}
	var far string
	lead := s.LastActivityAt.Add(identity.MaximumStampLead + time.Second).UTC().Format(time.RFC3339Nano)
	if err := pool.Raw().QueryRow(ctx, `SELECT jsonb_set($1::jsonb,'{Authentication,Proof,IssuedAt}',to_jsonb($2::text))::text`, string(wire), lead).Scan(&far); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `TRUNCATE public.clock_lead_after`); err != nil {
		t.Fatal(err)
	}
	if err := insert(ctx, after, far); !checkViolation(err) {
		t.Fatal("replacement admitted a proof leading VerifiedAt beyond the maximum stamp lead", err)
	}
	if err := insert(ctx, after, ceiling(100*time.Millisecond)); err != nil {
		t.Fatal("replacement refused a ValidUntil leading VerifiedAt+5m by 100ms", err)
	}
	if _, err := pool.Raw().Exec(ctx, `TRUNCATE public.clock_lead_after`); err != nil {
		t.Fatal(err)
	}
	if err := insert(ctx, after, ceiling(identity.MaximumStampLead+time.Second)); !checkViolation(err) {
		t.Fatal("replacement admitted a ValidUntil leading VerifiedAt+5m beyond the maximum stamp lead", err)
	}
}
