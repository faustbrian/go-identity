package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// SCIMStandaloneTerminalPreconditionPreparationMigrationSource extends the
// existing one-way preparation guard to a known-provenance standalone User
// PATCH whose retained version-1 native result is a typed precondition abort.
// Install it after the exact disposition, provenance and unstarted-retirement
// histories, before selecting the corresponding protected Work reader.
//
// Installation changes no stored custody. The native reader must still decode
// the canonical result and bind the complete original claim and frozen plan,
// while the SCIM owner holds deletion admission and its current clear hold and
// authenticates the ciphertext. This storage guard grants none of that authority.
// Existing committed and unstarted transitions are unchanged. Keep this additive
// guard on code rollback; erased ciphertext cannot be recovered by a down step.
type SCIMStandaloneTerminalPreconditionPreparationMigrationSource struct {
	Base    migrations.Source
	Version migrations.Version
}

// Load appends one bounded transactional guard replacement without data I/O,
// table scans, backfills or changes to the original claim, journal or result.
func (s SCIMStandaloneTerminalPreconditionPreparationMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || nilStatusSource(s.Base) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, invalidRequestKey()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	history, err := s.Base.Load(ctx)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(history) >= migrations.MaxMigrationFiles || !validSCIMPreparationDispositionHistory(history, s.Version) ||
		!validSCIMPreparationProvenanceHistory(history) || !validSCIMTerminalPreconditionPreparationHistory(history) {
		return nil, invalidRequestKey()
	}
	sql, err := scimStandaloneTerminalPreconditionPreparationSQL()
	if err != nil {
		return nil, err
	}
	step, err := migrations.NewMigration(s.Version, "identity_scim_standalone_terminal_precondition_preparation", migrations.TransactionModeDefault, sql, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return append(append([]migrations.Migration(nil), history...), step), nil
}

func validSCIMTerminalPreconditionPreparationHistory(history []migrations.Migration) bool {
	steps := [...]struct{ name, sql string }{
		{"identity_scim_unstarted_preparation_retirement", scimUnstartedPreparationRetirementSQL},
		{"identity_scim_unstarted_preparation_retirement_validate", scimUnstartedPreparationRetirementValidateSQL},
	}
	var provenanceIndexed bool
	matched := 0
	for _, migration := range history {
		if migration.Name() == "identity_scim_standalone_terminal_precondition_preparation" {
			return false
		}
		provenanceIndexed = provenanceIndexed || migration.Name() == "identity_scim_standalone_preparation_provenance_index"
		for i, expected := range steps {
			if migration.Name() != expected.name {
				continue
			}
			want, err := migrations.NewMigration(migration.Version(), expected.name, migrations.TransactionModeDefault, expected.sql, "")
			if err != nil || !provenanceIndexed || matched != i || migration != want {
				return false
			}
			matched++
		}
	}
	return matched == len(steps)
}

func scimStandaloneTerminalPreconditionPreparationSQL() (string, error) {
	// Retain the published transition guard verbatim except for one additional
	// terminal eligibility arm. Its earlier checks still bind the pending disposal
	// and permit only the original ciphertext-to-marker transition in this Work.
	const declaration = "CREATE OR REPLACE FUNCTION identity.scim_standalone_preparation_guard()"
	_, guard, found := strings.Cut(scimUnstartedPreparationRetirementSQL, declaration)
	_, quotedBody, opened := strings.Cut(guard, " AS $guard$")
	body, tail, closed := strings.Cut(quotedBody, "$guard$;")
	const existing = "  RAISE EXCEPTION 'request input disposition requires committed or retired custody' USING ERRCODE='23514';"
	if !found || !opened || !closed || tail != "" || strings.Count(guard, existing) != 1 {
		return "", identity.UnavailableError{}
	}
	guard = strings.Replace(guard, existing, scimStandaloneTerminalPreconditionCustodySQL+" THEN\n "+existing+"\n  END IF;", 1)
	return "SET LOCAL lock_timeout='5s';\nSET LOCAL statement_timeout='5s';\n" +
		scimStandaloneTerminalPreconditionPreflightPrefix + body + scimStandaloneTerminalPreconditionPreflightSuffix + declaration + guard, nil
}

// The supplied history proves what should be installed, not what is installed
// on this primary. Refuse to replace an unknown, missing or disabled guard.
const scimStandaloneTerminalPreconditionPreflightPrefix = `DO $terminal_precondition_preflight$
BEGIN
 IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_trigger t
  JOIN pg_catalog.pg_proc p ON p.oid=t.tgfoid
  JOIN pg_catalog.pg_language l ON l.oid=p.prolang
  WHERE t.tgrelid=pg_catalog.to_regclass('identity.request_key_mappings')
  AND t.tgname='request_key_mapping_preparation_guard' AND NOT t.tgisinternal
  AND t.tgenabled='O' AND t.tgtype=23 AND t.tgqual IS NULL AND t.tgnargs=0
  AND t.tgattr=''::pg_catalog.int2vector AND t.tgparentid=0 AND t.tgconstraint=0
  AND p.oid=pg_catalog.to_regprocedure('identity.scim_standalone_preparation_guard()')
  AND NOT p.prosecdef AND p.provolatile='v' AND l.lanname='plpgsql' AND p.proconfig=ARRAY['search_path=pg_catalog']
  AND p.prosrc=$installed_predecessor$`

const scimStandaloneTerminalPreconditionPreflightSuffix = `$installed_predecessor$)
 OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_constraint c
  WHERE c.conrelid=pg_catalog.to_regclass('identity.identity_command_id_claims')
  AND c.conname='identity_scim_preparation_retirement_shape' AND c.contype='c' AND c.convalidated) THEN
  RAISE EXCEPTION 'standalone preparation disposition requires its exact installed predecessor' USING ERRCODE='55000';
 END IF;
END
$terminal_precondition_preflight$;
`

// Frozen from encodeJournalResultFailure's version-1 native wire shape; the
// receipt-format test compares the complete encoding, not just its code field.
// Keep migration bytes stable if later receipt versions add fields. Binding is
// intentionally checked by the protected Go reader's canonical/claim decoder,
// not a second SQL implementation of JSON or commandSafeFields' CBOR codec.
const scimStandaloneTerminalPreconditionReceiptSuffix = `,"Outcome":1,"User":{"ID":"","TenantID":"","Status":"","Version":0},"AuditEventID":"","RetryAfter":0,"ExpectedVersion":0,"Profile":null,"Revocation":null,"Unlink":null,"Link":null,"Identifier":null,"Feature":{"Operation":{"Owner":"scim","OperationID":"identity.scim.user-patch","SchemaID":"identity.scim.user-patch.native-v1","SchemaVersion":1,"RecordRequirement":2,"VersionPolicy":2},"BeforeVersion":0,"AfterVersion":0},"FeatureFailure":2}`

// This necessary storage predicate accepts only the native noncommit envelope
// and its original live claim/journal scope. Full canonical binding and frozen
// plan validation precede custody disclosure in the selected native Work reader.
// Invalid JSON/UTF-8 fails the write closed; no opaque result is interpreted as
// the selected failure. The original identity and outcome are never rewritten.
const scimStandaloneTerminalPreconditionCustodySQL = `  IF NOT EXISTS (
     SELECT 1 FROM identity.identity_command_id_claims k
     JOIN identity.commands j USING(command_id,tenant_id,purpose)
     CROSS JOIN LATERAL (SELECT convert_from(j.result,'UTF8')::json AS receipt) v
     WHERE k.command_id=OLD.command_id AND k.tenant_id=OLD.tenant_id AND k.purpose=OLD.route_id
      AND NOT k.retired AND k.scim_preparation_retired_by IS NULL
      AND OLD.scim_preparation_profile IS NOT NULL AND j.command_plan IS NOT NULL
      AND j.state='aborted' AND j.terminal_class='conflict' AND j.result_version=1
      AND j.result=convert_to('{"Binding":'||(v.receipt->'Binding')::text||'` + scimStandaloneTerminalPreconditionReceiptSuffix + `','UTF8')
      AND v.receipt#>>'{Binding,CommandID}'=translate(rtrim(encode(OLD.command_id,'base64'),'='),'+/','-_')
      AND v.receipt#>>'{Binding,CorrelationID}'=translate(rtrim(encode(OLD.command_id,'base64'),'='),'+/','-_')
      AND v.receipt#>>'{Binding,TenantID}'=OLD.tenant_id::text
      AND v.receipt#>>'{Binding,ActorID}'=OLD.actor_id::text
      AND v.receipt#>>'{Binding,ActorKind}'='service-account'
      AND v.receipt#>>'{Binding,OperationID}'=OLD.route_id
      AND v.receipt#>>'{Binding,SchemaID}'='identity.scim.user-patch.native-v1'
      AND v.receipt#>>'{Binding,SchemaVersion}'='1'
      AND v.receipt#>>'{Binding,PolicyVersion}'=OLD.scim_preparation_policy_version::text
      AND octet_length(v.receipt#>>'{Binding,UserID}') BETWEEN 1 AND 128
      AND octet_length(v.receipt#>>'{Binding,RecordID}') BETWEEN 1 AND 128
      AND v.receipt#>>'{Binding,LinkMode}'='0'
      AND v.receipt#>'{Binding,AnonymousFlowID}' IS NULL)`
