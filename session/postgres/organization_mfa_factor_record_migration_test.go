package postgres

import (
	"context"
	"errors"
	"math"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestOrganizationMFAPasswordFactorRecordMigrationHasThreeBoundedStages(t *testing.T) {
	source := OrganizationMFAPasswordFactorRecordMigrationSource{Schema: "session_store", Version: migrations.Version(math.MaxInt64) - 2}
	history, err := source.Load(t.Context())
	if err != nil || len(history) != 3 {
		t.Fatal("organization MFA factor migration lost a stage", err)
	}
	locks := []string{"ACCESS EXCLUSIVE", "SHARE UPDATE EXCLUSIVE", "ACCESS EXCLUSIVE"}
	for i, step := range history {
		sql := step.UpSQL()
		if step.Version() != source.Version+migrations.Version(i) || step.TransactionMode() != migrations.TransactionModeDefault || step.DownSQL() != "" {
			t.Fatal("organization MFA factor migration changed its forward allocation", i)
		}
		if !strings.HasPrefix(sql, "SET LOCAL lock_timeout='2s';\nSET LOCAL search_path=pg_catalog;\nLOCK TABLE \"session_store\".sessions IN "+locks[i]+" MODE;\n") {
			t.Fatal("stage lost its bounded lock prelude", step.Name())
		}
		if strings.Contains(sql, "security_key") || strings.Contains(sql, "security-key-mfa") || strings.Contains(sql, "@schema") || strings.Contains(sql, "@previous") || strings.Contains(sql, "@branch@") || strings.Contains(sql, "@require_validated@") {
			t.Fatal("stage kept a template name or placeholder", step.Name())
		}
	}
	expand, validate, cutover := history[0].UpSQL(), history[1].UpSQL(), history[2].UpSQL()
	// The introducing step guards that the predecessor pair is installed and
	// validated before adding either replacement.
	for _, name := range []string{"session_record_binding_organization_mfa_password_v1", "session_credential_continuation_organization_mfa_password_v1"} {
		if !strings.Contains(expand, "c.conname='"+name+"'\n AND c.contype='c' AND c.convalidated") || !strings.Contains(cutover, "DROP CONSTRAINT "+name+";") {
			t.Fatal("expansion guard or cutover lost the predecessor", name)
		}
	}
	for _, name := range []string{"session_record_binding_organization_mfa_factor_v1", "session_credential_continuation_organization_mfa_factor_v1"} {
		if !strings.Contains(expand, "ADD CONSTRAINT "+name+" CHECK") || !strings.Contains(validate, "VALIDATE CONSTRAINT "+name+";") || strings.Contains(cutover, "DROP CONSTRAINT "+name) {
			t.Fatal("replacement not added, validated and kept", name)
		}
	}
	for _, want := range []string{") IS TRUE) NOT VALID", "identity.organization-mfa-factor.record.v1:session_record_binding_organization_mfa_password_v1:' || md5(prior_record || chr(10) || next_record)", "identity.organization-mfa-factor.continuation.v1:session_credential_continuation_organization_mfa_password_v1:"} {
		if !strings.Contains(expand, want) {
			t.Fatal("expansion lost", want)
		}
	}
	if !strings.Contains(validate, "(NOT false OR replacement.convalidated)") || !strings.Contains(cutover, "(NOT true OR replacement.convalidated)") {
		t.Fatal("ownership check lost its validation requirement")
	}
}

func TestOrganizationMFAFactorRecordBranchAdmitsOnlyOTPAndSecurityKeyBearerOrganizations(t *testing.T) {
	otp, err := organizationMFAPasswordOTPRecordBranch()
	if err != nil {
		t.Fatal(err)
	}
	key, err := organizationMFAPasswordSecurityKeyRecordBranch()
	if err != nil {
		t.Fatal(err)
	}
	for method, branch := range map[string]string{"otp": otp, "security-key": key} {
		schema := map[string]string{"otp": "19", "security-key": "23"}[method]
		for _, want := range []string{"'Organization'->'Present'='true'::jsonb", "record->>'Schema'='" + schema + "'", "NOT record ? 'CSRF'", "record->'MFA'->>'Method'='" + method + "'", "NOT record ? 'TrustedDevice'", "identity.password.mfa-primary"} {
			if !strings.Contains(branch, want) {
				t.Fatal(method, "branch lost", want)
			}
		}
		for _, refused := range []string{"'Organization'->'Present'='false'", "Method'='totp'", "Method'='recovery-code'", "MagicLink'->>"} {
			if strings.Contains(branch, refused) {
				t.Fatal(method, "branch admits", refused)
			}
		}
	}
	if !strings.Contains(key, "COLLATE \"C\"") || strings.Contains(otp, "COLLATE \"C\"") {
		t.Fatal("factor branches lost their stored timeline rules")
	}
}

func TestOrganizationMFAPasswordFactorRecordMigrationRejectsInvalidInput(t *testing.T) {
	for _, source := range []OrganizationMFAPasswordFactorRecordMigrationSource{
		{},
		{Schema: "public", Version: 50},
		{Schema: "bad schema", Version: 50},
		{Schema: "session.store", Version: 50},
		{Schema: "session_store"},
		{Schema: "session_store", Version: migrations.Version(math.MaxInt64) - 1},
	} {
		history, err := source.Load(t.Context())
		if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || history != nil {
			t.Fatal("invalid organization MFA factor migration yielded history", source, err)
		}
	}
	source := OrganizationMFAPasswordFactorRecordMigrationSource{Schema: "session_store", Version: 50}
	//glippy:ignore nil-context -- this test proves a nil context is rejected.
	if history, err := source.Load(nil); err == nil || history != nil {
		t.Fatal("nil migration context admitted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if history, err := source.Load(ctx); !errors.Is(err, context.Canceled) || history != nil {
		t.Fatal("cancelled migration lost cancellation or returned history", err)
	}
}
