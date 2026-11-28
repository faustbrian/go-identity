package impersonationpostgres

import (
	"context"
	"errors"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestConfigurableQuorumMigrationPreservesDenialHistory(t *testing.T) {
	prefix, err := (DenialMigrationSource{}).Load(t.Context())
	if err != nil || len(prefix) != 9 {
		t.Fatal("load denial predecessor", err)
	}
	var source migrations.Source = ConfigurableQuorumMigrationSource{}
	history, err := source.Load(t.Context())
	if err != nil || len(history) != 10 {
		t.Fatal("configurable quorum must append one migration to denial history", err)
	}
	for i := range prefix {
		if history[i] != prefix[i] {
			t.Fatal("configurable quorum rewrote published denial history", i+1)
		}
	}
	step := history[9]
	if step.Version() != 10 || step.Name() != "identity_impersonation_configurable_quorum" || step.TransactionMode() != migrations.TransactionModeDefault || step.DownSQL() != "" {
		t.Fatal("quorum maintenance changed its permanent identity, atomic execution or retained-history contract")
	}
	if !strings.HasPrefix(step.UpSQL(), "SET LOCAL lock_timeout = '5s';\n") {
		t.Fatal("existing-owner DDL does not bound lock acquisition to the maintenance transaction")
	}
	again, err := source.Load(t.Context())
	if err != nil || len(again) != len(history) {
		t.Fatal("reload quorum history", err)
	}
	for i := range history {
		if history[i] != again[i] {
			t.Fatal("quorum source is not stable between loads", i)
		}
	}
	history[0], history[9] = migrations.Migration{}, migrations.Migration{}
	reloaded, err := source.Load(t.Context())
	if err != nil || len(reloaded) != 10 || reloaded[0] != again[0] || reloaded[9] != again[9] {
		t.Fatal("quorum history aliases caller-owned storage", err)
	}
}

func TestConfigurableQuorumMigrationExtendsOnlyGrantAndApprovalOwners(t *testing.T) {
	history, err := (ConfigurableQuorumMigrationSource{}).Load(t.Context())
	if err != nil || len(history) != 10 {
		t.Fatal("load configurable quorum migration", err)
	}
	sql := history[9].UpSQL()
	for _, required := range []string{
		"ALTER TABLE identity_impersonation.grants",
		"ADD COLUMN required_approvals smallint NOT NULL DEFAULT 1",
		"CHECK(required_approvals BETWEEN 1 AND 32)",
		"DROP CONSTRAINT grants_check2,",
		"CHECK((state='pending_approval' AND version BETWEEN 1 AND required_approvals) OR (state='approved' AND version=required_approvals+1))",
		"ALTER TABLE identity_impersonation.approvals",
		"ADD COLUMN request_version smallint NOT NULL DEFAULT 1",
		"CHECK(request_version BETWEEN 1 AND 32)",
		"DROP CONSTRAINT approvals_pkey",
		"PRIMARY KEY(tenant_id,grant_id,approver_id)",
		"UNIQUE(tenant_id,grant_id,request_version)",
	} {
		if !strings.Contains(sql, required) {
			t.Fatal("quorum migration lost its bounded threshold/version or independent reviewer uniqueness", required)
		}
	}
	for _, forbidden := range []string{
		"CREATE TABLE", "CREATE SCHEMA", "DROP TABLE", "CASCADE", "IF EXISTS", "IF NOT EXISTS",
		"DROP TRIGGER", "DISABLE TRIGGER", "DROP FUNCTION", "REFERENCES ", "DROP COLUMN",
		"DROP CONSTRAINT grants_check,", "DROP CONSTRAINT grants_check1,",
		"UPDATE identity_impersonation", "DELETE FROM", "TRUNCATE", "INSERT INTO",
		"ALTER TABLE identity_impersonation.active_grants", "ALTER TABLE identity_impersonation.denials",
		"ALTER TABLE identity_impersonation.revocations", "ALTER TABLE identity_impersonation.stops",
		"ALTER TABLE identity_impersonation.stop_proofs", "approvals_tenant_id_command_id_key",
		"approvals_tenant_id_grant_id_requester_id_target_id_request_dige_fkey",
		"reject_revoked_approval", "reject_denied_revocation", "preserve_approval",
	} {
		if strings.Contains(sql, forbidden) {
			t.Fatal("quorum migration changes another owner, removes a retained guard, or hides schema mismatch", forbidden)
		}
	}
}

func TestConfigurableQuorumMigrationPreservesImmutableRequestAndSingleDecisionAdvance(t *testing.T) {
	history, err := (ConfigurableQuorumMigrationSource{}).Load(t.Context())
	if err != nil || len(history) != 10 {
		t.Fatal("load configurable quorum migration", err)
	}
	sql := history[9].UpSQL()
	for _, required := range []string{
		"CREATE OR REPLACE FUNCTION identity_impersonation.preserve_request() RETURNS trigger LANGUAGE plpgsql",
		"ROW(NEW.tenant_id,NEW.grant_id,NEW.requester_id,NEW.target_id,NEW.request_digest,NEW.encrypted_payload,NEW.requested_at,NEW.expires_at,NEW.required_approvals)",
		"ROW(OLD.tenant_id,OLD.grant_id,OLD.requester_id,OLD.target_id,OLD.request_digest,OLD.encrypted_payload,OLD.requested_at,OLD.expires_at,OLD.required_approvals)",
		"OLD.state<>'pending_approval'",
		"OLD.version NOT BETWEEN 1 AND OLD.required_approvals",
		"NEW.version<>OLD.version+1",
		"NEW.state='pending_approval' AND NEW.version BETWEEN 1 AND NEW.required_approvals",
		"NEW.state='approved' AND NEW.version=NEW.required_approvals+1",
		"RAISE EXCEPTION 'impersonation request is immutable' USING ERRCODE='23514'",
		"RETURN NEW",
	} {
		if !strings.Contains(sql, required) {
			t.Fatal("quorum trigger lost an immutable input or permits an invalid decision transition", required)
		}
	}
	if strings.Count(sql, "CREATE OR REPLACE FUNCTION") != 1 {
		t.Fatal("quorum maintenance replaces a function outside immutable request ownership")
	}
}

func TestConfigurableQuorumMigrationRejectsNilAndPreservesCancellation(t *testing.T) {
	source := ConfigurableQuorumMigrationSource{}
	var invalid identity.InvalidInputError
	if history, err := source.Load(nil); !errors.As(err, &invalid) || history != nil {
		t.Fatal("nil context produced partial quorum history", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if history, err := source.Load(ctx); !errors.Is(err, context.Canceled) || history != nil {
		t.Fatal("cancelled context produced history or lost its cancellation cause", err)
	}
}
