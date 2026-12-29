package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestOAuthMFAIssuanceMigrationStages(t *testing.T) {
	source := OAuthMFAIssuanceMigrationSource{Schema: "session_store", Version: 90, ValidationVersion: 95, CutoverVersion: 96}
	history, err := source.Load(t.Context())
	if err != nil || len(history) != 3 || history[0].Version() != 90 || history[1].Version() != 95 || history[2].Version() != 96 {
		t.Fatal("missing separate forward stages", err)
	}
	for _, step := range history {
		if step.TransactionMode() != migrations.TransactionModeDefault || step.DownSQL() != "" || strings.Contains(step.UpSQL(), "@") || !strings.Contains(step.UpSQL(), "lock_timeout='2s'") {
			t.Fatal("unresolved, unbounded or destructive migration")
		}
	}
	if !strings.Contains(history[0].UpSQL(), "NOT VALID") || strings.Contains(history[0].UpSQL(), "VALIDATE CONSTRAINT") || strings.Contains(history[0].UpSQL(), "DROP CONSTRAINT") || !strings.Contains(history[1].UpSQL(), "VALIDATE CONSTRAINT session_issuances_purpose_oauth_mfa_v1") || strings.Contains(history[1].UpSQL(), "DROP CONSTRAINT") || !strings.Contains(history[2].UpSQL(), "DROP CONSTRAINT") {
		t.Fatal("expansion validated or dropped, or the predecessor left before cutover")
	}
	for _, purpose := range []string{"identity.mfa.totp-verify", "identity.mfa.otp-verify", "identity.mfa.recovery-use", "identity.mfa.security-key-assert-verify", "identity.oauth.callback"} {
		if !strings.Contains(history[0].UpSQL(), purpose) {
			t.Fatal("expansion lost a purpose", purpose)
		}
	}
	for _, change := range []func(*OAuthMFAIssuanceMigrationSource){
		func(s *OAuthMFAIssuanceMigrationSource) { s.Schema = "public" },
		func(s *OAuthMFAIssuanceMigrationSource) { s.Version = 0 },
		func(s *OAuthMFAIssuanceMigrationSource) { s.ValidationVersion = s.Version },
		func(s *OAuthMFAIssuanceMigrationSource) { s.CutoverVersion = s.ValidationVersion },
	} {
		invalid := source
		change(&invalid)
		if got, err := invalid.Load(t.Context()); err == nil || got != nil {
			t.Fatal("invalid source admitted")
		}
	}
	if err := RequireOAuthMFAIssuanceSchema(t.Context(), nil, "session_store"); err == nil {
		t.Fatal("issuance readiness admitted a missing pool")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := source.Load(ctx); !errors.Is(err, context.Canceled) || got != nil {
		t.Fatal("cancellation lost", err)
	}
}

// Readiness parses the purpose CHECK and fails closed on any shape the
// issuance histories do not install, even when it names every purpose.
func TestParsePurposeCheckFailsClosed(t *testing.T) {
	all := "'identity.oauth.callback'::text, 'identity.mfa.totp-verify'::text, 'identity.mfa.otp-verify'::text, 'identity.mfa.recovery-use'::text, 'identity.mfa.security-key-assert-verify'::text"
	accepted := map[string]int{
		"CHECK ((purpose = ANY (ARRAY[" + all + "])))":                                                                                    5,
		"CHECK (((purpose = ANY (ARRAY['identity.session.issue'::text, 'it''s'::text])) OR (purpose = 'identity.oauth.callback'::text)))": 3,
		"CHECK ((((purpose = 'a'::text) OR (purpose = 'b'::text)) OR (purpose = ANY (ARRAY['c'::text]))))":                                3,
	}
	for definition, want := range accepted {
		got, ok := parsePurposeCheck(definition)
		if !ok || len(got) != want {
			t.Fatal("installed purpose CHECK shape refused", definition, got)
		}
	}
	if got, _ := parsePurposeCheck("CHECK ((purpose = ANY (ARRAY['it''s'::text])))"); len(got) != 1 {
		t.Fatal("doubled quote not decoded")
	} else if _, ok := got["it's"]; !ok {
		t.Fatal("doubled quote not decoded", got)
	}
	for _, definition := range []string{
		"CHECK ((purpose <> 'identity.mfa.totp-verify'::text))",
		"CHECK ((NOT (purpose = ANY (ARRAY[" + all + "]))))",
		"CHECK (((purpose = ANY (ARRAY[" + all + "])) AND (purpose <> 'identity.mfa.totp-verify'::text)))",
		"CHECK ((purpose IS NOT NULL))",
		"CHECK ((marker = ANY (ARRAY[" + all + "])))",
		"CHECK ((purpose = ANY (ARRAY[" + all + "]))) NOT VALID",
		"CHECK ((purpose = 'unterminated))",
		"CHECK ((purpose = ANY (ARRAY[])))",
		"CHECK (purpose = 'a'::text",
		"(purpose = 'a'::text)",
		"CHECK ((purpose = 'a'::text) OR)",
	} {
		if got, ok := parsePurposeCheck(definition); ok || got != nil {
			t.Fatal("purpose CHECK shape admitted", definition, got)
		}
	}
}
