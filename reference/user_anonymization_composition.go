package reference

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// userAnonymizationCompositionNamespace owns the composition ledger: the
// durable record of every lifecycle consumer any graph on this database has
// composed, which the never-composed absence proof reads.
const userAnonymizationCompositionNamespace = "identity_user_anonymization_composition"

const userAnonymizationCompositionVersion migrations.Version = 1

// UserAnonymizationCompositionMigrationNamespace is the native ledger
// namespace of the lifecycle composition ledger.
const UserAnonymizationCompositionMigrationNamespace = userAnonymizationCompositionNamespace

// UserAnonymizationCompositionMigrationSource returns the identity/postgres
// lifecycle composition ledger every graph records its consumers in. Install
// it after MigrationSource with the native runner and
// UserAnonymizationCompositionMigrationNamespace. ReferenceMigrationPlan and
// Apply include it, and Check reports identity/postgres as MigrationRequired
// until it is installed.
func (s StoreSet) UserAnonymizationCompositionMigrationSource() migrations.Source {
	return userAnonymizationCompositionSource{}
}

type userAnonymizationCompositionSource struct{}

func (userAnonymizationCompositionSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	history, err := userAnonymizationCompositionHistory()
	if err != nil {
		return nil, err
	}
	return history.history, ctx.Err()
}

// userAnonymizationCompositionSQL creates the ledger and its single row.
// predates_users records whether accounts already existed, so earlier
// compositions this ledger never saw cannot be ruled out.
func userAnonymizationCompositionSQL() string {
	quoted := make([]string, 0, len(identity.UserAnonymizeConsumers()))
	for _, consumer := range identity.UserAnonymizeConsumers() {
		quoted = append(quoted, "'"+consumer+"'")
	}
	return `SET LOCAL lock_timeout='2s';
CREATE TABLE identity.composed_lifecycle_consumers (
 consumer_id text COLLATE "C" PRIMARY KEY CHECK (consumer_id IN (` + strings.Join(quoted, ",") + `)),
 first_composed_at timestamptz NOT NULL
);
CREATE TABLE identity.composition_ledger (
 singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
 created_at timestamptz NOT NULL,
 predates_users boolean NOT NULL,
 composed_at timestamptz NOT NULL
);
INSERT INTO identity.composition_ledger(singleton,created_at,predates_users,composed_at)
 SELECT true,statement_timestamp(),EXISTS(SELECT 1 FROM identity.users),statement_timestamp();`
}

func userAnonymizationCompositionHistory() (migrationHistory, error) {
	step, err := migrations.NewMigration(userAnonymizationCompositionVersion, "identity_user_anonymization_composition",
		migrations.TransactionModeDefault, userAnonymizationCompositionSQL(), "")
	if err != nil {
		return migrationHistory{}, identity.UnavailableError{}
	}
	return migrationHistory{namespace: userAnonymizationCompositionNamespace, history: []migrations.Migration{step},
		owners: map[migrations.Version]ModuleID{userAnonymizationCompositionVersion: "identity/postgres"},
		guards: []migrationGuard{{version: userAnonymizationCompositionVersion, schema: "identity",
			tables: []string{"composed_lifecycle_consumers", "composition_ledger"}}}}, nil
}

// userAnonymizationComposition is the set of lifecycle consumers this graph
// composes: its configuration, and from startup on its migration catalog.
type userAnonymizationComposition struct {
	mu        sync.Mutex
	consumers map[string]bool
}

func newUserAnonymizationComposition(c StoreConfiguration, p referenceWorkflowProfiles) *userAnonymizationComposition {
	composition := &userAnonymizationComposition{consumers: make(map[string]bool, len(userAnonymizationConsumerMap))}
	for _, entry := range userAnonymizationConsumerMap {
		if entry.composed(c, p) {
			composition.consumers[entry.id] = true
		}
	}
	return composition
}

// addCatalog marks every consumer whose own history the graph installs.
func (c *userAnonymizationComposition) addCatalog(catalog []migrationHistory) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, entry := range userAnonymizationConsumerMap {
		for _, h := range catalog {
			if slices.Contains(entry.namespaces, h.namespace) {
				c.consumers[entry.id] = true
			}
		}
	}
}

func (c *userAnonymizationComposition) composes(consumer string) bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.consumers[consumer]
}

func (c *userAnonymizationComposition) list() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]string, 0, len(c.consumers))
	for consumer := range c.consumers {
		out = append(out, consumer)
	}
	slices.Sort(out)
	return out
}

// The row update is the lock every composition write takes: it conflicts
// with the FOR SHARE an absence proof holds.
const (
	userAnonymizationCompositionTouchSQL  = `UPDATE identity.composition_ledger SET composed_at=statement_timestamp() WHERE singleton`
	userAnonymizationCompositionRecordSQL = `INSERT INTO identity.composed_lifecycle_consumers(consumer_id,first_composed_at)
 SELECT consumer,statement_timestamp() FROM pg_catalog.unnest($1::text[]) AS consumer ON CONFLICT DO NOTHING`
)

// writeUserAnonymizationComposition records consumers as composed in tx. It
// waits for every absence proof that holds the ledger row.
func writeUserAnonymizationComposition(ctx context.Context, tx pgx.Tx, consumers []string) error {
	tag, err := tx.Exec(ctx, userAnonymizationCompositionTouchSQL)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return identity.UnavailableError{}
	}
	_, err = tx.Exec(ctx, userAnonymizationCompositionRecordSQL, consumers)
	return err
}

// recordUserAnonymizationComposition runs at startup, before any feature
// serves, and records every consumer this graph composes in one transaction.
func (s StoreSet) recordUserAnonymizationComposition(ctx context.Context) error {
	composition := s.state.features.lifecycleComposition
	if composition == nil {
		return identity.InvalidInputError{Field: "reference_user_anonymization_composition"}
	}
	catalog, err := s.migrationCatalog(ctx)
	if err != nil {
		return err
	}
	composition.addCatalog(catalog)
	tx, err := s.state.pool.Raw().BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return checkFailure(ctx, err)
	}
	defer func() {
		//glippy:ignore context/no-background -- the rollback must release the ledger lock after caller cancellation, under its own bound.
		cleanup, finish := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer finish()
		_ = tx.Rollback(cleanup)
	}()
	if _, err := tx.Exec(ctx, `SET LOCAL lock_timeout='5s'`); err != nil {
		return checkFailure(ctx, err)
	}
	if err := writeUserAnonymizationComposition(ctx, tx, composition.list()); err != nil {
		return checkFailure(ctx, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return checkFailure(ctx, err)
	}
	return nil
}

// userAnonymizationAbsence proves frozen consumers never composed for the
// settlement. It answers false whenever absence cannot be shown.
type userAnonymizationAbsence struct {
	composition *userAnonymizationComposition
}

var _ kernel.UserAnonymizeConsumerAbsence = userAnonymizationAbsence{}

// userAnonymizationAbsence is the never-composed proof for the settlement
// composition: pass it as UserAnonymizeSettlementServiceConfig.Absence.
func (s StoreSet) userAnonymizationAbsence() kernel.UserAnonymizeConsumerAbsence {
	if s.state == nil || s.state.features == nil || s.state.features.userAnonymization == nil {
		return nil
	}
	return userAnonymizationAbsence{composition: s.state.features.lifecycleComposition}
}

// ProveUserAnonymizeConsumerNeverComposed answers true only when this graph
// does not compose consumer, no graph on this database recorded or installed
// it, and none of its storage holds rows for the scope's user. With lock it
// first takes FOR SHARE on the composition ledger row, which every
// composition write updates first.
func (a userAnonymizationAbsence) ProveUserAnonymizeConsumerNeverComposed(ctx context.Context, read kernel.UserAnonymizeAbsenceRead, scope kernel.UserAnonymizeCascadeScope, consumer string, lock bool) (bool, error) {
	if read == nil || a.composition == nil {
		return false, identity.UnavailableError{}
	}
	entry, ok := userAnonymizationConsumerEntryFor(consumer)
	if !ok || entry.always != "" || entry.unknowable != "" || a.composition.composes(consumer) {
		return false, nil
	}
	ledger := `SELECT predates_users,composed_at FROM identity.composition_ledger WHERE singleton`
	if lock {
		ledger += ` FOR SHARE`
	}
	var predatesUsers bool
	var composedAt time.Time
	if err := read(ctx, ledger, nil, &predatesUsers, &composedAt); errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	recorded, err := readBool(ctx, read, `SELECT EXISTS(SELECT 1 FROM identity.composed_lifecycle_consumers WHERE consumer_id=$1)`, consumer)
	if err != nil || recorded {
		return false, err
	}
	for _, namespace := range entry.namespaces {
		applied, err := tableHasRows(ctx, read, "public", "golib_migrations_"+namespace, "", nil)
		if err != nil || applied {
			return false, err
		}
	}
	// Off-database storage cannot be searched, and a graph without user
	// anonymization composes such a consumer without recording it here, so an
	// off-database consumer is never proven absent. Before this ledger
	// existed, only a witnessing native history could show an earlier
	// composition.
	if entry.offPG || predatesUsers && !entry.witnessed {
		return false, nil
	}
	for _, probe := range entry.probes {
		if probe.function != "" {
			present, err := readBool(ctx, read, `SELECT pg_catalog.to_regprocedure($1) IS NOT NULL`, probe.function)
			if err != nil {
				return false, err
			}
			if !present {
				exists, err := readBool(ctx, read, `SELECT pg_catalog.to_regclass($1) IS NOT NULL`, probe.schema+"."+probe.table)
				if err != nil || exists {
					// The rows exist but cannot be attributed to a user.
					return false, err
				}
				continue
			}
		}
		held, err := tableHasRows(ctx, read, probe.schema, probe.table, probe.predicate, []any{string(scope.TenantID), string(scope.UserID)})
		if err != nil || held {
			return false, err
		}
	}
	return true, nil
}

// tableHasRows reports whether schema.table exists and holds a row matching
// predicate. Only a missing table answers false without reading it.
func tableHasRows(ctx context.Context, read kernel.UserAnonymizeAbsenceRead, schema, table, predicate string, args []any) (bool, error) {
	exists, err := readBool(ctx, read, `SELECT pg_catalog.to_regclass($1) IS NOT NULL`, schema+"."+table)
	if err != nil || !exists {
		return false, err
	}
	query := `SELECT EXISTS(SELECT 1 FROM ` + pgx.Identifier{schema, table}.Sanitize()
	if predicate != "" {
		query += ` WHERE ` + predicate
	}
	var held bool
	if err := read(ctx, query+`)`, args, &held); err != nil {
		return false, err
	}
	return held, nil
}

func readBool(ctx context.Context, read kernel.UserAnonymizeAbsenceRead, query string, arg string) (bool, error) {
	var value bool
	if err := read(ctx, query, []any{arg}, &value); err != nil {
		return false, err
	}
	return value, nil
}
