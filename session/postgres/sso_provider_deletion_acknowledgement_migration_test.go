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

func TestSSOProviderDeletionAcknowledgementMigration(t *testing.T) {
	source := SSOProviderDeletionAcknowledgementMigrationSource{Schema: "session_store", Version: 100}
	var loader migrations.Source = source
	history, err := loader.Load(t.Context())
	if err != nil || len(history) != 1 {
		t.Fatal("load the independent session acknowledgement migration", err)
	}
	step := history[0]
	if step.Version() != 100 || step.Name() != "identity_session_sso_provider_deletion_acknowledgements" ||
		step.DownSQL() != "" || step.TransactionMode() != migrations.TransactionModeDefault {
		t.Fatal("migration must keep the caller's allocation and be forward-only")
	}
	for _, required := range []string{
		"SET LOCAL lock_timeout = '5s';",
		`CREATE TABLE "session_store".sso_provider_deletion_acknowledgements`,
		"PRIMARY KEY(tenant_id,cascade_id,generation)",
		"REFERENCES identity.commands(command_id,tenant_id,purpose)",
		"CHECK(sp_revision>0)",
		"CHECK(idp_revision>0)",
		"CHECK(octet_length(acknowledgement) BETWEEN 1 AND 1024)",
		"BEFORE UPDATE OR DELETE",
	} {
		if !strings.Contains(step.UpSQL(), required) {
			t.Error("migration lost its bounded storage invariant:", required)
		}
	}
	if strings.Contains(step.UpSQL(), "sso_providers.") || strings.Contains(step.UpSQL(), "@schema@") {
		t.Fatal("session migration depends on provider storage or unresolved identifiers")
	}
	repeated, err := source.Load(t.Context())
	if err != nil || len(repeated) != 1 || repeated[0].Checksum() != step.Checksum() {
		t.Fatal("loading a migration changed its history", err)
	}
}

func TestSSOProviderDeletionAcknowledgementMigrationRejectsInvalidScope(t *testing.T) {
	for _, source := range []SSOProviderDeletionAcknowledgementMigrationSource{
		{Schema: "identity; select 1", Version: 1},
		{Schema: "session_store"},
		{Schema: "session_store", Version: math.MaxInt64 + 1},
	} {
		var invalid identity.InvalidInputError
		if history, err := source.Load(t.Context()); history != nil || !errors.As(err, &invalid) {
			t.Fatal("accepted invalid schema or allocation")
		}
	}
	source := SSOProviderDeletionAcknowledgementMigrationSource{Schema: "session_store", Version: 1}
	var invalid identity.InvalidInputError
	if history, err := source.Load(nil); history != nil || !errors.As(err, &invalid) {
		t.Fatal("accepted nil context")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if history, err := source.Load(ctx); history != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("discarded context cancellation")
	}
}
