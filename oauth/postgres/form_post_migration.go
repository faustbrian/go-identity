package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// FormPostMigrationSource admits the form_post response mode for
// existing-account signin transactions in the RP schema. Apply after
// MigrationSource on the same primary, before configuring a form_post
// provider. Version and Version+1 are caller-selected unused positive history
// versions; this source owns no runner or transaction lifetime.
//
// The expansion takes two history versions so no step scans the table under
// an exclusive lock. Version adds the replacement constraint NOT VALID, which
// skips the scan, and drops the query-only constraint, each under a bounded
// lock; from then on new rows are checked. Version+1 validates the existing
// rows on its own, under a lock that does not block reads or writes. Existing
// rows are all query and stay valid; code that predates the expansion never
// writes form_post. No down SQL.
type FormPostMigrationSource struct {
	Schema  string
	Version migrations.Version
}

var _ migrations.Source = FormPostMigrationSource{}

// Load returns both expansion steps without IO. An invalid schema or version,
// a nil context or cancellation return no partial history.
func (s FormPostMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !rpSchemaName(s.Schema) || s.Version == 0 || s.Version >= migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "oauth_form_post_migration"}
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	schema := pgx.Identifier{s.Schema}.Sanitize()
	add, err := migrations.NewMigration(s.Version, "identity_oauth_form_post_response_mode", migrations.TransactionModeDefault, strings.ReplaceAll(formPostResponseModeAdd, "@schema@", schema), "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	validate, err := migrations.NewMigration(s.Version+1, "identity_oauth_form_post_response_mode_validate", migrations.TransactionModeDefault, strings.ReplaceAll(formPostResponseModeValidate, "@schema@", schema), "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{add, validate}, nil
}

// form_post is admitted only for existing-account signin; every other RP
// operation stays query-only. NOT VALID skips the scan; both ALTERs take
// their brief lock under the bounded lock_timeout.
const formPostResponseModeAdd = `SET LOCAL lock_timeout='2s';
ALTER TABLE @schema@.transactions ADD CONSTRAINT transactions_response_mode_form_post_check CHECK(response_mode='query' OR (response_mode='form_post' AND operation='identity.oauth.signin-start')) NOT VALID;
ALTER TABLE @schema@.transactions DROP CONSTRAINT transactions_response_mode_check;`

// VALIDATE takes SHARE UPDATE EXCLUSIVE, which admits concurrent reads and
// writes while the existing rows are scanned.
const formPostResponseModeValidate = `SET LOCAL lock_timeout='2s';
ALTER TABLE @schema@.transactions VALIDATE CONSTRAINT transactions_response_mode_form_post_check;`

// FormPostLinkMigrationSource extends the form_post response mode to
// explicit account linking (identity.account.link-start), which v1 requires
// for the Apple form_post profile. Apply after FormPostMigrationSource on the
// same primary, before serving form_post link starts. Version, Version+1
// and Version+2 are caller-selected unused positive history versions.
//
// Version adds the wider constraint NOT VALID beside the signin-only one,
// skipping the scan, under a bounded lock; Version+1 validates it under a
// lock that admits reads and writes; Version+2, the cutover, drops the
// signin-only transactions_response_mode_form_post_check and renames the
// wider constraint to that name in one transaction. The canonical name that
// readiness and catalog guards require exists at every step, and form_post
// link rows are admitted only after the cutover. No down SQL.
type FormPostLinkMigrationSource struct {
	Schema  string
	Version migrations.Version
}

var _ migrations.Source = FormPostLinkMigrationSource{}

// Load returns all three expansion steps without IO. An invalid schema or version,
// a nil context or cancellation return no partial history.
func (s FormPostLinkMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !rpSchemaName(s.Schema) || s.Version == 0 || s.Version >= migrations.Version(math.MaxInt64-1) {
		return nil, identity.InvalidInputError{Field: "oauth_form_post_link_migration"}
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	schema := pgx.Identifier{s.Schema}.Sanitize()
	add, err := migrations.NewMigration(s.Version, "identity_oauth_form_post_link_response_mode", migrations.TransactionModeDefault, strings.ReplaceAll(formPostLinkResponseModeAdd, "@schema@", schema), "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	validate, err := migrations.NewMigration(s.Version+1, "identity_oauth_form_post_link_response_mode_validate", migrations.TransactionModeDefault, strings.ReplaceAll(formPostLinkResponseModeValidate, "@schema@", schema), "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	rename, err := migrations.NewMigration(s.Version+2, "identity_oauth_form_post_link_response_mode_cutover", migrations.TransactionModeDefault, strings.ReplaceAll(formPostLinkResponseModeCutover, "@schema@", schema), "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{add, validate, rename}, nil
}

// form_post is admitted for existing-account signin and explicit linking;
// every other RP operation stays query-only.
const formPostLinkResponseModeAdd = `SET LOCAL lock_timeout='2s';
ALTER TABLE @schema@.transactions ADD CONSTRAINT transactions_response_mode_form_post_link_check CHECK(response_mode='query' OR (response_mode='form_post' AND operation IN ('identity.oauth.signin-start','identity.account.link-start'))) NOT VALID;`

const formPostLinkResponseModeValidate = `SET LOCAL lock_timeout='2s';
ALTER TABLE @schema@.transactions VALIDATE CONSTRAINT transactions_response_mode_form_post_link_check;`

// The cutover drops the signin-only canonical constraint and renames the
// validated wider one to its name in one transaction, so the name readiness
// and catalog guards require exists at every step; an interrupted cutover
// leaves the signin-only constraint in place.
const formPostLinkResponseModeCutover = `SET LOCAL lock_timeout='2s';
ALTER TABLE @schema@.transactions DROP CONSTRAINT transactions_response_mode_form_post_check;
ALTER TABLE @schema@.transactions RENAME CONSTRAINT transactions_response_mode_form_post_link_check TO transactions_response_mode_form_post_check;`

// FormPostLinkReceiptMigrationSource records the one server-side receipt of
// a form_post link callback. The provider's cross-site POST moves its link
// transaction to received by compare-and-set, so a second POST for the same
// transaction is refused, and the ordinary callback completes only a received
// transaction. Apply after FormPostLinkMigrationSource on the same primary,
// before serving form_post link starts. Version and Version+1 are
// caller-selected unused positive history versions.
//
// Version adds the nullable form_post_received_at column, a catalog-only
// change, and a NOT VALID constraint that only a form_post link transaction
// may carry it, under a bounded lock; Version+1 validates that constraint
// under a lock that admits reads and writes. No existing row carries a
// receipt. No down SQL.
type FormPostLinkReceiptMigrationSource struct {
	Schema  string
	Version migrations.Version
}

var _ migrations.Source = FormPostLinkReceiptMigrationSource{}

// Load returns both steps without IO. An invalid schema or version, a nil
// context or cancellation return no partial history.
func (s FormPostLinkReceiptMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !rpSchemaName(s.Schema) || s.Version == 0 || s.Version >= migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "oauth_form_post_link_receipt_migration"}
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	schema := pgx.Identifier{s.Schema}.Sanitize()
	add, err := migrations.NewMigration(s.Version, "identity_oauth_form_post_link_receipt", migrations.TransactionModeDefault, strings.ReplaceAll(formPostLinkReceiptAdd, "@schema@", schema), "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	validate, err := migrations.NewMigration(s.Version+1, "identity_oauth_form_post_link_receipt_validate", migrations.TransactionModeDefault, strings.ReplaceAll(formPostLinkReceiptValidate, "@schema@", schema), "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{add, validate}, nil
}

const formPostLinkReceiptAdd = `SET LOCAL lock_timeout='2s';
ALTER TABLE @schema@.transactions ADD COLUMN form_post_received_at timestamptz;
ALTER TABLE @schema@.transactions ADD CONSTRAINT transactions_form_post_received_check CHECK(form_post_received_at IS NULL OR (response_mode='form_post' AND operation='identity.account.link-start')) NOT VALID;`

const formPostLinkReceiptValidate = `SET LOCAL lock_timeout='2s';
ALTER TABLE @schema@.transactions VALIDATE CONSTRAINT transactions_form_post_received_check;`
