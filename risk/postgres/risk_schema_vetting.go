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

// riskSchemaColumn is one installed column of a risk-owned table.
type riskSchemaColumn struct{ Table, Column, Type string }

// riskSchemaViolations lists every installed table or column in schema that
// is not in the vetted allowlist with exactly its allowed type, and every
// global binding: a foreign key from the schema into the global-authority
// tables, or a column of the global-authority version type (the type of
// identity.global_authorities.version, the identity.version domain). CHECK bodies are
// not compared; they cannot bind the global authority without such a key or
// column. An empty result is the no-global-binding proof for that schema.
func riskSchemaViolations(ctx context.Context, q riskSchemaQuerier, schema string) ([]string, error) {
	rows, err := q.Query(ctx, `SELECT c.relname, a.attname, pg_catalog.format_type(a.atttypid, a.atttypmod)
 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
 JOIN pg_catalog.pg_attribute a ON a.attrelid=c.oid AND a.attnum>0 AND NOT a.attisdropped
 WHERE n.nspname=$1 AND c.relkind IN ('r','p')
 ORDER BY c.relname, a.attnum`, schema)
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	var installed []riskSchemaColumn
	for rows.Next() {
		var col riskSchemaColumn
		if err := rows.Scan(&col.Table, &col.Column, &col.Type); err != nil {
			rows.Close()
			return nil, identity.UnavailableError{}
		}
		installed = append(installed, col)
	}
	rows.Close()
	if rows.Err() != nil {
		return nil, identity.UnavailableError{}
	}
	var violations []string
	for _, col := range installed {
		columns, ok := riskSchemaAllowlist[col.Table]
		if !ok {
			violations = append(violations, "table "+col.Table)
			continue
		}
		if want, ok := columns[col.Column]; !ok || want != col.Type {
			violations = append(violations, "column "+col.Table+"."+col.Column+" "+col.Type)
		}
	}
	var foreignKeys int
	if err := q.QueryRow(ctx, `SELECT count(*) FROM pg_catalog.pg_constraint k
 JOIN pg_catalog.pg_class c ON c.oid=k.conrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
 JOIN pg_catalog.pg_class r ON r.oid=k.confrelid JOIN pg_catalog.pg_namespace rn ON rn.oid=r.relnamespace
 WHERE k.contype='f' AND n.nspname=$1 AND rn.nspname='identity'
 AND r.relname IN ('global_authorities','global_authority_cascades','global_authority_consumers')`, schema).Scan(&foreignKeys); err != nil {
		return nil, identity.UnavailableError{}
	}
	if foreignKeys != 0 {
		violations = append(violations, "foreign key into the global authority")
	}
	var globalTyped int
	if err := q.QueryRow(ctx, `SELECT count(*) FROM pg_catalog.pg_attribute a
 JOIN pg_catalog.pg_class c ON c.oid=a.attrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname=$1 AND a.attnum>0 AND NOT a.attisdropped AND a.atttypid IN (
 SELECT ga.atttypid FROM pg_catalog.pg_attribute ga JOIN pg_catalog.pg_class gc ON gc.oid=ga.attrelid
 JOIN pg_catalog.pg_namespace gn ON gn.oid=gc.relnamespace
 WHERE gn.nspname='identity' AND gc.relname='global_authorities' AND ga.attname='version')`, schema).Scan(&globalTyped); err != nil {
		return nil, identity.UnavailableError{}
	}
	if globalTyped != 0 {
		violations = append(violations, "column of the global authority version type")
	}
	sort.Strings(violations)
	return slices.Compact(violations), nil
}

// riskContributorGlobalBindings declares, for every kernel contributor this
// package registers, what it binds of the global authority. Every entry must be
// "none" for the identity/risk global-compromise acknowledgement to hold; a
// test fails on any contributor missing from this registry.
var riskContributorGlobalBindings = map[string]string{
	"CaptchaSiteAuthority":             "none",
	"CaptchaSiteConfigurationChange":   "none",
	"CaptchaSiteSecretRotation":        "none",
	"HIBPCacheResetAuthority":          "none",
	"HIBPConfigurationChangeAuthority": "none",
	"Repository":                       "none",
	"RiskPolicyChangeAuthority":        "none",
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
