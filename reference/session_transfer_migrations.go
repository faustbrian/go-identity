package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

const transferSessionIssuanceConstraint = "session_issuances.session_issuances_purpose_session_transfer_v1"

type sessionTransferHistory struct{ schema, predecessor string }

func (s StoreSet) sessionTransferMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	f := s.state.features
	if f == nil || f.session == nil || f.session.transferHistory == nil {
		return catalog, nil
	}
	t := f.session.transferHistory
	if t.predecessor != sessionIssuancePredecessor(catalog, t.schema) {
		return nil, identity.InvalidInputError{Field: "reference_session_transfer_history"}
	}
	catalog, err := counterPreparationMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	links, err := (sessionpg.TransferMigrationSource{Schema: t.schema, Version: 1}).Load(ctx)
	if err != nil {
		return nil, err
	}
	issuance, err := (sessionpg.TransferIssuanceMigrationSource{Schema: t.schema, Version: 2, ValidationVersion: 3, PreviousConstraint: t.predecessor}).Load(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, migrationHistory{namespace: "identity_session_transfer", history: append(links, issuance...),
		owners: map[migrations.Version]ModuleID{1: "identity/session/postgres", 2: "identity/session/postgres", 3: "identity/session/postgres"},
		guards: []migrationGuard{{version: 1, schema: t.schema, tables: []string{"session_transfer_links", "session_transfer_source_order"}},
			{version: 3, schema: t.schema, constraints: []string{transferSessionIssuanceConstraint}}}}), nil
}
