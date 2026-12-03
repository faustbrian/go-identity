package postgres

import (
	"context"
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestTransferIssuanceMigrationAppendsSeparateForwardSteps(t *testing.T) {
	source := TransferIssuanceMigrationSource{Schema: "session_store", Version: 120, ValidationVersion: 121, PreviousConstraint: "session_issuances_purpose_v5"}
	var selected migrations.Source = source
	steps, err := selected.Load(t.Context())
	if err != nil || len(steps) != 2 {
		t.Fatalf("want separate expansion and validation: %v", err)
	}
	for index, expected := range []struct {
		version migrations.Version
		name    string
	}{
		{120, "identity_session_transfer_issuance_expand"},
		{121, "identity_session_transfer_issuance_validate"},
	} {
		step := steps[index]
		if step.Version() != expected.version || step.Name() != expected.name || step.TransactionMode() != migrations.TransactionModeDefault || step.DownSQL() != "" {
			t.Fatalf("step %d lost its permanent forward-only transaction: %#v", index, step)
		}
		if !strings.HasPrefix(step.UpSQL(), "SET LOCAL lock_timeout = '5s';\n") || strings.Contains(step.UpSQL(), "@") {
			t.Fatalf("step %d lost its bounded resolved SQL", index)
		}
	}
	expansion := steps[0].UpSQL()
	for _, required := range []string{
		`LOCK TABLE "session_store".session_issuances IN ACCESS EXCLUSIVE MODE;`,
		"pg_catalog.pg_get_expr(c.conbin,c.conrelid)",
		"c.conname='session_issuances_purpose_v5' AND c.contype='c' AND c.convalidated",
		"c.conkey=ARRAY[a.attnum]",
		"a.attname='purpose' AND NOT a.attisdropped",
		"ERRCODE='55000'",
		"ADD CONSTRAINT session_issuances_purpose_session_transfer_v1 CHECK ((%s) OR purpose=%L) NOT VALID",
		"'identity.session.transfer-consume'",
		"DROP CONSTRAINT %I','session_store','session_issuances_purpose_v5'",
	} {
		if !strings.Contains(expansion, required) {
			t.Fatalf("expansion does not preserve the selected validated purpose-only predicate: missing %q", required)
		}
	}
	if strings.Contains(expansion, "VALIDATE CONSTRAINT") || strings.Contains(expansion, "IF EXISTS") || strings.Contains(expansion, "IF NOT EXISTS") {
		t.Fatal("expansion scans retained rows or adopts a replaced constraint")
	}
	add := strings.Index(expansion, "ADD CONSTRAINT")
	drop := strings.Index(expansion, "DROP CONSTRAINT")
	if add < 0 || drop < add {
		t.Fatal("expansion must add the new enforcement before removing the predecessor")
	}
	const validation = "SET LOCAL lock_timeout = '5s';\nALTER TABLE \"session_store\".session_issuances VALIDATE CONSTRAINT session_issuances_purpose_session_transfer_v1;"
	if steps[1].UpSQL() != validation {
		t.Fatal("validation must scan only the exact newly owned constraint in its later transaction")
	}
	again, err := source.Load(t.Context())
	if err != nil || len(again) != 2 || again[0] != steps[0] || again[1] != steps[1] {
		t.Fatal("source changed SQL or checksums between loads", err)
	}
	steps[0] = migrations.Migration{}
	reloaded, err := source.Load(t.Context())
	if err != nil || len(reloaded) != 2 || reloaded[0] != again[0] {
		t.Fatal("caller mutation changed retained migration history", err)
	}
}

func TestTransferIssuanceMigrationSelectsInstalledOptionalPurposeHistory(t *testing.T) {
	for _, previous := range []string{
		"session_issuances_purpose_check", "session_issuances_purpose_v2", "session_issuances_purpose_v3",
		"session_issuances_purpose_v4", "session_issuances_purpose_v5", "session_issuances_purpose_v6",
		"session_issuances_purpose_v7", "session_issuances_purpose_v8", "session_issuances_purpose_username_v1",
		"session_issuances_purpose_phone_password_v1", "session_issuances_purpose_phone_otp_v1",
		"session_issuances_purpose_anonymous_v1", "session_issuances_purpose_anonymous_upgrade_v1",
		"session_issuances_purpose_passkey_v1", "session_issuances_purpose_passkey_signup_v1",
		"session_issuances_purpose_oauth_v1", "session_issuances_purpose_sso_oidc_v1",
		"session_issuances_purpose_sso_oauth2_v1", "session_issuances_purpose_sso_saml_v1",
		"session_issuances_purpose_sso_saml_idp_v1", "session_issuances_purpose_onetap_v1",
	} {
		t.Run(previous, func(t *testing.T) {
			source := TransferIssuanceMigrationSource{Schema: "other_sessions", Version: 120, ValidationVersion: 121, PreviousConstraint: previous}
			steps, err := source.Load(t.Context())
			if err != nil || len(steps) != 2 || !strings.Contains(steps[0].UpSQL(), "c.conname='"+previous+"'") || !strings.Contains(steps[1].UpSQL(), `"other_sessions".session_issuances`) {
				t.Fatalf("selected supported history was not retained: %v", err)
			}
		})
	}
}

func TestTransferIssuanceMigrationRejectsInvalidConfiguration(t *testing.T) {
	valid := TransferIssuanceMigrationSource{Schema: "session_store", Version: 120, ValidationVersion: 121, PreviousConstraint: "session_issuances_purpose_v5"}
	for _, test := range []struct {
		name   string
		change func(*TransferIssuanceMigrationSource)
	}{
		{"missing schema", func(s *TransferIssuanceMigrationSource) { s.Schema = "" }},
		{"reserved schema", func(s *TransferIssuanceMigrationSource) { s.Schema = "identity" }},
		{"unsafe schema", func(s *TransferIssuanceMigrationSource) { s.Schema = "session_store;" }},
		{"zero version", func(s *TransferIssuanceMigrationSource) { s.Version = 0 }},
		{"missing validation", func(s *TransferIssuanceMigrationSource) { s.ValidationVersion = 0 }},
		{"equal versions", func(s *TransferIssuanceMigrationSource) { s.ValidationVersion = s.Version }},
		{"reversed versions", func(s *TransferIssuanceMigrationSource) { s.ValidationVersion = s.Version - 1 }},
		{"overflow version", func(s *TransferIssuanceMigrationSource) {
			s.Version = migrations.Version(math.MaxInt64) + 1
			s.ValidationVersion = s.Version + 1
		}},
		{"overflow validation", func(s *TransferIssuanceMigrationSource) { s.ValidationVersion = migrations.Version(math.MaxInt64) + 1 }},
		{"missing predecessor", func(s *TransferIssuanceMigrationSource) { s.PreviousConstraint = "" }},
		{"unknown predecessor", func(s *TransferIssuanceMigrationSource) { s.PreviousConstraint = "arbitrary_check" }},
		{"unsafe predecessor", func(s *TransferIssuanceMigrationSource) { s.PreviousConstraint = "session_issuances_purpose_v5';" }},
		{"successor predecessor", func(s *TransferIssuanceMigrationSource) {
			s.PreviousConstraint = "session_issuances_purpose_session_transfer_v1"
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			source := valid
			test.change(&source)
			steps, err := source.Load(t.Context())
			var invalid identity.InvalidInputError
			if steps != nil || !errors.As(err, &invalid) || invalid.Field != "session_transfer_issuance_migration" {
				t.Fatalf("want invalid configuration without partial history: %v", err)
			}
		})
	}
	if steps, err := valid.Load(nil); err == nil || steps != nil {
		t.Fatal("nil migration context admitted")
	}
	valid.Version, valid.ValidationVersion = migrations.Version(math.MaxInt64)-1, migrations.Version(math.MaxInt64)
	if steps, err := valid.Load(t.Context()); err != nil || len(steps) != 2 {
		t.Fatal("valid maximum allocation rejected", err)
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	deadline, stop := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer stop()
	for _, ctx := range []context.Context{cancelled, deadline} {
		if steps, err := valid.Load(ctx); steps != nil || !errors.Is(err, ctx.Err()) {
			t.Fatalf("want unchanged cancellation without partial history: %v", err)
		}
	}
}
