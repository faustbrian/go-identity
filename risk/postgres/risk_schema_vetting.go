package postgres

import (
	"context"
	"slices"
	"sort"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// riskSchemaQuerier is the read surface schema vetting needs; a transaction
// or connection satisfies it.
type riskSchemaQuerier interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
	QueryRow(context.Context, string, ...any) pgx.Row
}

// riskSchemaVetting is a closed vetted shape of a risk schema: every table's
// columns with exact types, every function with its allowed bodies (md5 of
// prosrc with the schema's quoted identifier replaced by @schema@, so a digest
// holds for any schema name) and every user trigger per table with the
// function in the same schema it must execute.
type riskSchemaVetting struct {
	Tables    map[string]map[string]string
	Functions map[string][]string
	Triggers  map[string]map[string]string
}

// riskSchemaTables is every vetted risk table name, sorted.
var riskSchemaTables = func() []string {
	names := make([]string, 0, len(riskSchemaAllowlist))
	for name := range riskSchemaAllowlist {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}()

// riskSchemaVetted is the production vetted shape.
var riskSchemaVetted = riskSchemaVetting{Tables: riskSchemaAllowlist, Functions: riskSchemaFunctions, Triggers: riskSchemaTriggers}

// riskSchemaViolations is the no-global-binding proof for one installed risk
// schema, against the production vetted shape. An empty result means:
// every table, column (with its exact type), function body and user trigger
// is vetted, and each trigger executes its vetted function in the same schema;
// the schema holds no view, materialized view, foreign table or row security
// policy; no
// foreign key reaches the global-authority tables; no column has the global
// authority's version type; and no object in the schema depends, by catalog
// dependency, on the global-authority tables or that type. CHECK bodies are
// not compared. Remaining limit: a value copied in by application code (for
// example a global version number stored as an ordinary integer) is not a
// catalog object; the contributor registry covers command-held bindings.
func riskSchemaViolations(ctx context.Context, q riskSchemaQuerier, schema string) ([]string, error) {
	return riskSchemaViolationsAgainst(ctx, q, schema, riskSchemaVetted)
}

func riskSchemaViolationsAgainst(ctx context.Context, q riskSchemaQuerier, schema string, vetted riskSchemaVetting) ([]string, error) {
	fail := func() ([]string, error) {
		if err := identity.CallerCause(ctx); err != nil {
			return nil, err
		}
		return nil, identity.UnavailableError{}
	}
	var violations []string
	rows, err := q.Query(ctx, `SELECT c.relname, a.attname, pg_catalog.format_type(a.atttypid, a.atttypmod)
 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
 JOIN pg_catalog.pg_attribute a ON a.attrelid=c.oid AND a.attnum>0 AND NOT a.attisdropped
 WHERE n.nspname=$1 AND c.relkind IN ('r','p')
 ORDER BY c.relname, a.attnum`, schema)
	if err != nil {
		return fail()
	}
	for rows.Next() {
		var table, column, typ string
		if err := rows.Scan(&table, &column, &typ); err != nil {
			rows.Close()
			return fail()
		}
		columns, ok := vetted.Tables[table]
		if !ok {
			violations = append(violations, "table "+table)
			continue
		}
		want, ok := columns[column]
		if !ok {
			violations = append(violations, "column "+table+"."+column+" "+typ)
		} else if want != typ {
			violations = append(violations, "type "+table+"."+column+" "+typ+" want "+want)
		}
	}
	rows.Close()
	if rows.Err() != nil {
		return fail()
	}
	rows, err = q.Query(ctx, `SELECT p.proname, md5(replace(p.prosrc, '"'||$1||'"', '@schema@')) FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname=$1 ORDER BY 1`, schema)
	if err != nil {
		return fail()
	}
	for rows.Next() {
		var name, body string
		if err := rows.Scan(&name, &body); err != nil {
			rows.Close()
			return fail()
		}
		bodies, ok := vetted.Functions[name]
		if !ok {
			violations = append(violations, "function "+name)
		} else if !slices.Contains(bodies, body) {
			violations = append(violations, "function body "+name)
		}
	}
	rows.Close()
	if rows.Err() != nil {
		return fail()
	}
	rows, err = q.Query(ctx, `SELECT c.relname, t.tgname, CASE WHEN p.pronamespace=n.oid THEN p.proname ELSE '' END
 FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_class c ON c.oid=t.tgrelid
 JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace JOIN pg_catalog.pg_proc p ON p.oid=t.tgfoid
 WHERE n.nspname=$1 AND NOT t.tgisinternal ORDER BY 1, 2`, schema)
	if err != nil {
		return fail()
	}
	for rows.Next() {
		var table, name, function string
		if err := rows.Scan(&table, &name, &function); err != nil {
			rows.Close()
			return fail()
		}
		want, ok := vetted.Triggers[table][name]
		if !ok {
			violations = append(violations, "trigger "+table+"."+name)
		} else if function != want {
			violations = append(violations, "trigger function "+table+"."+name)
		}
	}
	rows.Close()
	if rows.Err() != nil {
		return fail()
	}
	var views, policies, foreignKeys, globalTyped, dependencies int
	if err := q.QueryRow(ctx, `SELECT
 (SELECT count(*) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$1 AND c.relkind IN ('v','m','f')),
 (SELECT count(*) FROM pg_catalog.pg_policy p JOIN pg_catalog.pg_class c ON c.oid=p.polrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$1),
 (SELECT count(*) FROM pg_catalog.pg_constraint k JOIN pg_catalog.pg_class c ON c.oid=k.conrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
   WHERE k.contype='f' AND n.nspname=$1 AND k.confrelid IN (SELECT oid FROM pg_catalog.pg_class WHERE oid IN (to_regclass('identity.global_authorities'),to_regclass('identity.global_authority_cascades'),to_regclass('identity.global_authority_consumers')))),
 (SELECT count(*) FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_class c ON c.oid=a.attrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
   WHERE n.nspname=$1 AND a.attnum>0 AND NOT a.attisdropped AND a.atttypid=to_regtype('identity.version')),
 (SELECT count(*) FROM pg_catalog.pg_depend d, pg_catalog.pg_namespace n WHERE n.nspname=$1
   AND d.refobjid IN (SELECT o FROM (VALUES (to_regclass('identity.global_authorities')::oid),(to_regclass('identity.global_authority_cascades')::oid),(to_regclass('identity.global_authority_consumers')::oid),(to_regtype('identity.version')::oid)) v(o) WHERE o IS NOT NULL)
   AND ((d.classid='pg_catalog.pg_class'::regclass AND d.objid IN (SELECT oid FROM pg_catalog.pg_class WHERE relnamespace=n.oid))
     OR (d.classid='pg_catalog.pg_proc'::regclass AND d.objid IN (SELECT oid FROM pg_catalog.pg_proc WHERE pronamespace=n.oid))
     OR (d.classid='pg_catalog.pg_constraint'::regclass AND d.objid IN (SELECT oid FROM pg_catalog.pg_constraint WHERE connamespace=n.oid))
     OR (d.classid='pg_catalog.pg_type'::regclass AND d.objid IN (SELECT oid FROM pg_catalog.pg_type WHERE typnamespace=n.oid))
     OR (d.classid='pg_catalog.pg_trigger'::regclass AND d.objid IN (SELECT t.oid FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_class c ON c.oid=t.tgrelid WHERE c.relnamespace=n.oid))
     OR (d.classid='pg_catalog.pg_attrdef'::regclass AND d.objid IN (SELECT a.oid FROM pg_catalog.pg_attrdef a JOIN pg_catalog.pg_class c ON c.oid=a.adrelid WHERE c.relnamespace=n.oid))
     OR (d.classid='pg_catalog.pg_rewrite'::regclass AND d.objid IN (SELECT r.oid FROM pg_catalog.pg_rewrite r JOIN pg_catalog.pg_class c ON c.oid=r.ev_class WHERE c.relnamespace=n.oid))
     OR (d.classid='pg_catalog.pg_policy'::regclass AND d.objid IN (SELECT p.oid FROM pg_catalog.pg_policy p JOIN pg_catalog.pg_class c ON c.oid=p.polrelid WHERE c.relnamespace=n.oid))))`, schema).Scan(&views, &policies, &foreignKeys, &globalTyped, &dependencies); err != nil {
		return fail()
	}
	if views != 0 {
		violations = append(violations, "view, materialized view or foreign table")
	}
	if policies != 0 {
		violations = append(violations, "row security policy")
	}
	if foreignKeys != 0 {
		violations = append(violations, "foreign key into the global authority")
	}
	if globalTyped != 0 {
		violations = append(violations, "column of the global authority version type")
	}
	if dependencies != 0 {
		violations = append(violations, "dependency on the global authority")
	}
	sort.Strings(violations)
	return slices.Compact(violations), nil
}

// riskContributorBinding declares what one kernel contributor binds of the
// global authority. "none" binds nothing. "live-recheck" holds the deployment
// global-authority identity in its command fields and rechecks the current
// directory authority inside its own Work, so a global advance after Prepare
// refuses the original command; Test names the integration test proving it.
// Such command-held bindings are not catalog objects, so this registry, not
// the schema proof, covers them.
type riskContributorBinding struct{ Binding, Test string }

// riskContributorGlobalBindings declares the binding of every kernel
// contributor this package registers; a test fails on any contributor missing
// from it, and on any live-recheck entry whose test does not exist.
var riskContributorGlobalBindings = map[string]riskContributorBinding{
	"CaptchaSiteAuthority":             {Binding: "none"},
	"CaptchaSiteConfigurationChange":   {Binding: "none"},
	"CaptchaSiteSecretRotation":        {Binding: "none"},
	"HIBPCacheResetAuthority":          {Binding: "live-recheck", Test: "TestHIBPMutationsRequireActiveDirectoryAuthorityPostgres"},
	"HIBPConfigurationChangeAuthority": {Binding: "live-recheck", Test: "TestHIBPMutationsRequireActiveDirectoryAuthorityPostgres"},
	"Repository":                       {Binding: "none"},
	"RiskPolicyChangeAuthority":        {Binding: "none"},
}

// riskSchemaAllowlist is the closed set of risk-owned tables and their columns
// with exact types, the union across every documented risk migration source.
// Adding a table, column or type requires reviewing it for a global binding.
var riskSchemaAllowlist = map[string]map[string]string{
	"global_compromise_checkpoints": {
		"cascade_id":       "text",
		"epoch":            "bytea",
		"namespace_digest": "bytea",
		"observed_at":      "timestamp with time zone",
		"tenant_id":        "text",
	},
	"captcha_configuration_effects": {
		"after_revision":       "smallint",
		"command_id":           "bytea",
		"event_id":             "bytea",
		"operation":            "text",
		"site_id":              "bytea",
		"tenant_id":            "text",
		"verifier_binding":     "bytea",
		"verifier_key_version": "bigint",
	},
	"captcha_issued_evidence": {
		"anonymous_flow_id":       "text",
		"binding_digest":          "bytea",
		"command_id":              "bytea",
		"command_purpose":         "text",
		"consumer_binding_digest": "bytea",
		"consumer_command_id":     "bytea",
		"consumer_fingerprint":    "bytea",
		"consumer_generation":     "numeric",
		"consumer_purpose":        "text",
		"consumer_signature":      "bytea",
		"evidence_digest":         "bytea",
		"expires_at":              "timestamp with time zone",
		"hostname":                "text",
		"intent_digest":           "bytea",
		"issued_at":               "timestamp with time zone",
		"key_version":             "bigint",
		"proof_digest":            "bytea",
		"reserved_at":             "timestamp with time zone",
		"response_envelope":       "bytea",
		"state":                   "text",
		"tenant_id":               "text",
		"terminal_at":             "timestamp with time zone",
		"user_id":                 "text",
	},
	"captcha_replay_alias_versions": {
		"api_profile":           "text",
		"configuration_version": "text",
		"fingerprint":           "text",
		"key_version":           "bigint",
		"provider":              "text",
		"site":                  "text",
		"tenant_id":             "text",
	},
	"captcha_replay_aliases": {
		"api_profile":           "text",
		"command_id":            "bytea",
		"configuration_version": "text",
		"fingerprint":           "text",
		"provider":              "text",
		"site":                  "text",
		"tenant_id":             "text",
	},
	"captcha_replay_scope_keys": {
		"api_profile":           "text",
		"commitment":            "bytea",
		"configuration_version": "text",
		"key_version":           "bigint",
		"provider":              "text",
		"site":                  "text",
		"tenant_id":             "text",
	},
	"captcha_replay_scopes": {
		"api_profile":           "text",
		"configuration_version": "text",
		"provider":              "text",
		"site":                  "text",
		"tenant_id":             "text",
	},
	"captcha_replay_winners": {
		"api_profile":           "text",
		"binding_digest":        "bytea",
		"command_fingerprint":   "bytea",
		"command_id":            "bytea",
		"command_purpose":       "text",
		"configuration_digest":  "bytea",
		"configuration_version": "text",
		"generation":            "numeric",
		"intent_digest":         "bytea",
		"provider":              "text",
		"reserved_at":           "timestamp with time zone",
		"site":                  "text",
		"tenant_id":             "text",
	},
	"captcha_site_authority": {
		"api_profile":                "text",
		"command_operation":          "text",
		"configuration_command_id":   "bytea",
		"configuration_event_id":     "bytea",
		"configuration_operation":    "text",
		"configuration_version":      "text",
		"disabled_command_id":        "bytea",
		"disabled_event_id":          "bytea",
		"enabled":                    "boolean",
		"provider":                   "text",
		"revision":                   "numeric",
		"secret_rotation_command_id": "bytea",
		"secret_rotation_event_id":   "bytea",
		"secret_rotation_operation":  "text",
		"site":                       "text",
		"site_id":                    "bytea",
		"tenant_id":                  "text",
		"verifier_binding":           "bytea",
		"verifier_key_version":       "bigint",
	},
	"counter_aliases": {
		"counter_id":  "text",
		"dimension":   "text",
		"key_id":      "text",
		"key_version": "bigint",
		"operation":   "text",
		"tenant_id":   "text",
	},
	"counter_charges": {
		"allowed":             "boolean",
		"key_versions":        "bigint[]",
		"command_fingerprint": "bytea",
		"command_id":          "bytea",
		"counter_fingerprint": "bytea",
		"generation":          "numeric",
		"observed_at":         "timestamp with time zone",
		"operation":           "text",
		"policy_version":      "numeric",
		"prepared_at":         "timestamp with time zone",
		"tenant_id":           "text",
	},
	"counter_key_history": {
		"key_version": "bigint",
		"operation":   "text",
		"tenant_id":   "text",
		"tenant_key":  "text",
	},
	"counter_lockouts": {
		"binding_digest":    "bytea",
		"command_id":        "bytea",
		"command_operation": "text",
		"counter_id":        "text",
		"dimension":         "text",
		"ended_at":          "timestamp with time zone",
		"expires_at":        "timestamp with time zone",
		"operation":         "text",
		"policy_version":    "numeric",
		"record_id":         "text",
		"started_at":        "timestamp with time zone",
		"tenant_id":         "text",
		"version":           "numeric",
	},
	"counter_snapshots": {
		"command_id":  "bytea",
		"dimension":   "text",
		"expires_at":  "timestamp with time zone",
		"observed_at": "timestamp with time zone",
		"started_at":  "timestamp with time zone",
		"value":       "numeric",
	},
	"counter_windows": {
		"counter_id": "text",
		"dimension":  "text",
		"expires_at": "timestamp with time zone",
		"operation":  "text",
		"started_at": "timestamp with time zone",
		"tenant_id":  "text",
		"value":      "numeric",
		"window_us":  "bigint",
	},
	"durable_counter_aliases": {
		"dimension": "text",
		"key_id":    "text",
		"namespace": "text",
		"operation": "text",
		"phase":     "text",
		"root_key":  "text",
		"tenant_id": "text",
	},
	"durable_counter_attempts": {
		"attempt_digest": "bytea",
		"fingerprint":    "bytea",
		"namespace":      "text",
		"recorded_at":    "timestamp with time zone",
		"seal":           "bytea",
		"snapshots":      "bytea",
		"tenant_id":      "text",
	},
	"durable_counter_keys": {
		"key_id":      "text",
		"key_version": "bigint",
		"namespace":   "text",
		"operation":   "text",
		"phase":       "text",
		"tenant_id":   "text",
	},
	"durable_counter_scopes": {
		"key_marker": "bytea",
		"namespace":  "text",
		"records":    "bigint",
		"tenant_id":  "text",
	},
	"durable_counter_windows": {
		"dimension":  "text",
		"expires_at": "timestamp with time zone",
		"namespace":  "text",
		"operation":  "text",
		"phase":      "text",
		"root_key":   "text",
		"started_at": "timestamp with time zone",
		"tenant_id":  "text",
		"value":      "numeric",
		"window_us":  "bigint",
	},
	"hibp_cache_profiles": {
		"authority_namespace":      "text",
		"configuration_generation": "numeric(20,0)",
		"configuration_version":    "text",
		"last_command_id":          "bytea",
		"last_event_id":            "bytea",
		"policy_id":                "text",
		"policy_version":           "numeric(20,0)",
		"profile_id":               "bytea",
		"revision":                 "numeric(20,0)",
		"settings_digest":          "bytea",
		"tenant_id":                "text",
	},
	"hibp_cache_resets": {
		"actor_epoch":                     "numeric(20,0)",
		"actor_id":                        "bytea",
		"after_configuration_generation":  "numeric(20,0)",
		"after_version":                   "numeric(20,0)",
		"authority_namespace":             "text",
		"before_configuration_generation": "numeric(20,0)",
		"before_configuration_version":    "text",
		"before_settings_digest":          "bytea",
		"before_version":                  "numeric(20,0)",
		"command_id":                      "bytea",
		"command_operation":               "text",
		"configuration_version":           "text",
		"event_id":                        "bytea",
		"policy_id":                       "text",
		"policy_version":                  "numeric(20,0)",
		"profile_id":                      "bytea",
		"settings_digest":                 "bytea",
		"tenant_id":                       "text",
	},
	"velocity_prune_watermarks": {
		"namespace_digest": "bytea",
		"pruned_through":   "bigint",
		"seal":             "bytea",
		"tenant_id":        "text",
	},
	"velocity_retirements": {
		"namespace_digest": "bytea",
		"operation":        "text",
		"outcome":          "text",
		"phase":            "text",
		"recorded_at":      "timestamp with time zone",
		"retired_at":       "timestamp with time zone",
		"sequence":         "bigint",
		"tenant_id":        "text",
	},
	"durable_counter_retention": {
		"legacy_through": "timestamp with time zone",
		"singleton":      "boolean",
	},
	"user_anonymizations": {
		"acknowledgement":  "bytea",
		"cascade_id":       "text",
		"command_id":       "text",
		"consumer_id":      "text",
		"erased":           "numeric",
		"generation":       "numeric",
		"key_version":      "bigint",
		"manifest_version": "text",
		"occurred_at":      "timestamp with time zone",
		"present":          "boolean",
		"privacy_epoch":    "numeric",
		"state":            "text",
		"tenant_id":        "text",
		"user_id":          "text",
	},
	"issued_evidence": {
		"binding_digest":          "bytea",
		"command_id":              "bytea",
		"command_purpose":         "text",
		"evidence_digest":         "bytea",
		"expires_at":              "timestamp with time zone",
		"intent_digest":           "bytea",
		"issued_at":               "timestamp with time zone",
		"key_version":             "bigint",
		"policy_version":          "numeric",
		"proof_digest":            "bytea",
		"purpose":                 "text",
		"record_id":               "text",
		"reservation_command_id":  "bytea",
		"reservation_fingerprint": "bytea",
		"reservation_generation":  "numeric",
		"reservation_purpose":     "text",
		"reserved_at":             "timestamp with time zone",
		"response_envelope":       "bytea",
		"state":                   "text",
		"tenant_id":               "text",
		"user_id":                 "text",
	},
	"lockout_transitions": {
		"after_version":     "numeric",
		"authority_version": "numeric",
		"before_version":    "numeric",
		"binding_digest":    "bytea",
		"command_id":        "bytea",
		"command_operation": "text",
		"counter_id":        "text",
		"ended_at":          "timestamp with time zone",
		"expires_at":        "timestamp with time zone",
		"intent_digest":     "bytea",
		"operation":         "text",
		"policy_version":    "numeric",
		"record_id":         "text",
		"signing_version":   "bigint",
		"started_at":        "timestamp with time zone",
		"tenant_id":         "text",
	},
	"risk_policies": {
		"authority_namespace":          "text",
		"authorization_policy_id":      "text",
		"authorization_policy_version": "numeric(20,0)",
		"digest_key_generation":        "bigint",
		"digest_key_reference":         "text",
		"generation":                   "numeric(20,0)",
		"last_command_id":              "bytea",
		"last_event_id":                "bytea",
		"policy_version":               "numeric(20,0)",
		"revision":                     "numeric(20,0)",
		"risk_policy_id":               "bytea",
		"settings_digest":              "bytea",
		"tenant_id":                    "text",
	},
	"risk_policy_changes": {
		"actor_epoch":                  "numeric(20,0)",
		"actor_id":                     "bytea",
		"after_generation":             "numeric(20,0)",
		"after_version":                "numeric(20,0)",
		"authority_namespace":          "text",
		"authorization_policy_id":      "text",
		"authorization_policy_version": "numeric(20,0)",
		"before_generation":            "numeric(20,0)",
		"before_policy_version":        "numeric(20,0)",
		"before_settings_digest":       "bytea",
		"before_version":               "numeric(20,0)",
		"command_id":                   "bytea",
		"command_operation":            "text",
		"digest_key_generation":        "bigint",
		"digest_key_reference":         "text",
		"event_id":                     "bytea",
		"policy_version":               "numeric(20,0)",
		"risk_policy_id":               "bytea",
		"settings_digest":              "bytea",
		"tenant_id":                    "text",
	},
	"velocity_aliases": {
		"dimension":   "text",
		"key_id":      "text",
		"key_rank":    "smallint",
		"key_version": "bigint",
		"sequence":    "bigint",
	},
	"velocity_attempts": {
		"attempt_digest":      "bytea",
		"attempt_limit":       "bigint",
		"counter_fingerprint": "bytea",
		"namespace_digest":    "bytea",
		"operation":           "text",
		"outcome":             "text",
		"phase":               "text",
		"policy_version":      "numeric",
		"position_seal":       "bytea",
		"prepared_at":         "timestamp with time zone",
		"recorded_at":         "timestamp with time zone",
		"replay_position":     "bigint",
		"replay_seal":         "bytea",
		"sequence":            "bigint",
		"tenant_id":           "text",
		"window_us":           "bigint",
	},
	"velocity_epochs": {
		"activated_at":                   "timestamp with time zone",
		"applied_generation":             "numeric",
		"applied_position":               "bigint",
		"applied_seal":                   "bytea",
		"epoch":                          "bytea",
		"generation":                     "numeric",
		"healthy_at":                     "timestamp with time zone",
		"journal_started_at":             "timestamp with time zone",
		"lease_expires_at":               "timestamp with time zone",
		"lease_owner":                    "bytea",
		"lifecycle_revision":             "numeric(20,0)",
		"maximum_window_us":              "bigint",
		"namespace_digest":               "bytea",
		"publication_confirmed_at":       "timestamp with time zone",
		"publication_id":                 "bytea",
		"publication_lifecycle_event_id": "bytea",
		"replay_from":                    "timestamp with time zone",
		"replay_through":                 "timestamp with time zone",
		"state":                          "text",
		"tenant_id":                      "text",
		"unavailable_lifecycle_event_id": "bytea",
		"unavailable_lifecycle_revision": "numeric(20,0)",
	},
	"velocity_replay_completions": {
		"command_id":       "text",
		"completed_at":     "timestamp with time zone",
		"epoch":            "bytea",
		"event_id":         "bytea",
		"generation":       "numeric(20,0)",
		"namespace_digest": "bytea",
		"tenant_id":        "text",
	},
	"velocity_snapshots": {
		"dimension":   "text",
		"expires_at":  "timestamp with time zone",
		"observed_at": "timestamp with time zone",
		"phase":       "text",
		"sequence":    "bigint",
		"started_at":  "timestamp with time zone",
		"value":       "numeric",
		"window_us":   "bigint",
	},
	"velocity_targets": {
		"dimension": "text",
		"phase":     "text",
		"sequence":  "bigint",
		"window_us": "bigint",
	},
}

// riskSchemaFunctions is the closed set of risk schema functions and every
// vetted body (md5 of prosrc); later migrations may replace a body.
var riskSchemaFunctions = map[string][]string{
	"captcha_configuration_effect_immutable": {"99a25b28873ad4ef31a058e9aa45cfc3"},
	"captcha_configuration_successor_only":   {"7573b5de1c7c47ce01772491a65998d8"},
	"captcha_site_disable_only":              {"0c5f5d1af425476b5d500109c26f334b", "55a5ff6ded947d041e501c53680b6e31", "c4e53132fee982f331ee6c44eb0bc1a1"},
	"guard_counter_key_versions":             {"74d8c1f0a792c2f5178a6c7a1b3ba349"},
	"hibp_cache_effect_immutable":            {"879d87bdb9bd811277aed1bb74548768"},
	"hibp_cache_profile_sequential":          {"23b49bd6e72f2ffa5be595abc761647c", "765e4b06b0ef507521d1ae6e172fb1fc"},
	"durable_counter_retention_immutable":    {"4830f385a0d057ad3215882d040ec782"},
	"keep_user_anonymization":                {"88e0df7169d15ff7ef0ec2f0d1a1c96f"},
	"risk_policy_effect_immutable":           {"af7044a9be101787c8786d22dac1a222"},
	"risk_policy_sequential":                 {"fa8b5be4f5a9e5984400fbd2c2bd39dd"},
}

// riskSchemaTriggers is the closed set of user triggers per risk table, each
// with the function in the same schema it executes.
var riskSchemaTriggers = map[string]map[string]string{
	"captcha_configuration_effects": {"captcha_configuration_effect_immutable": "captcha_configuration_effect_immutable"},
	"captcha_site_authority": {
		"captcha_configuration_successor_update": "captcha_configuration_successor_only",
		"captcha_site_disable_only":              "captcha_site_disable_only",
		"captcha_site_initial_update":            "captcha_site_disable_only",
	},
	"counter_charges":           {"risk_counter_key_versions_immutable": "guard_counter_key_versions"},
	"hibp_cache_profiles":       {"hibp_cache_profile_sequential": "hibp_cache_profile_sequential"},
	"user_anonymizations":       {"user_anonymization_guard": "keep_user_anonymization"},
	"durable_counter_retention": {"durable_counter_retention_immutable": "durable_counter_retention_immutable"},
	"hibp_cache_resets":         {"hibp_cache_effect_immutable": "hibp_cache_effect_immutable"},
	"risk_policies":             {"risk_policy_sequential": "risk_policy_sequential"},
	"risk_policy_changes":       {"risk_policy_effect_immutable": "risk_policy_effect_immutable"},
}
