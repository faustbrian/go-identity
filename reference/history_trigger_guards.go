package reference

import (
	"maps"
	"slices"

	migrations "github.com/faustbrian/go-migrations/v3"
)

// historyTriggerGuards are guard triggers of histories in the identity schema,
// by namespace and step version, each with the exact function, timing,
// events and columns its step creates. withHistoryTriggerGuards adds them to
// the composed histories, only for steps each history composes. A trigger a
// later composing step redefines, or one with a WHEN clause, is not listed;
// see the trigger guard allowlist.
var historyTriggerGuards = map[string]map[migrations.Version][]migrationTrigger{
	"identity_authorization_user_anonymization": {
		1: {
			{table: "user_anonymize_authorization_acknowledgements", name: "keep_user_anonymize_authorization_acknowledgement", function: "keep_user_anonymize_authorization_acknowledgement", before: true, row: true, update: true, del: true},
			{table: "user_anonymize_authorization_acknowledgements", name: "keep_user_anonymize_authorization_acknowledgements", function: "keep_user_anonymize_authorization_acknowledgement", before: true, truncate: true},
		},
	},
	"identity_delivery_user_anonymize_completion": {
		1: {
			{table: "delivery_user_anonymize_completions", name: "delivery_user_anonymize_completion_guard", function: "keep_delivery_user_anonymize_completion", before: true, row: true, update: true, del: true},
		},
	},
	"identity_organization_kernel": {
		2300: {
			{table: "identity_command_id_claims", name: "identity_request_key_expiry_guard", function: "request_key_expiry_immutable", before: true, row: true, update: true, del: true},
			{table: "identity_command_id_claims", name: "identity_request_key_expiry_truncate", function: "request_key_expiry_immutable", before: true, truncate: true},
		},
	},
	"identity_password_change_unclaimed_retirement": {
		5310: {
			{table: "identity_command_id_claims", name: "password_change_preparation_retirement_immutable", function: "guard_password_change_preparation_retirement", before: true, row: true, insert: true, update: true, del: true},
			{table: "identity_command_id_claims", name: "password_change_preparation_retirement_no_truncate", function: "guard_password_change_preparation_retirement", before: true, truncate: true},
		},
	},
	"identity_request_preparation_disposition": {
		5202: {
			{table: "request_key_mappings", name: "request_key_mapping_preparation_insert_guard", function: "scim_standalone_preparation_guard", before: true, row: true, insert: true},
		},
	},
	"identity_scim_standalone_preparation": {
		5300: {
			{table: "request_key_mappings", name: "scim_preparation_provenance_immutable", function: "keep_scim_preparation_provenance", before: true, row: true, update: true},
		},
		5303: {
			{table: "identity_command_id_claims", name: "scim_preparation_retirement_immutable", function: "guard_scim_preparation_retirement", before: true, row: true, insert: true, update: true, del: true},
			{table: "identity_command_id_claims", name: "scim_preparation_retirement_no_truncate", function: "guard_scim_preparation_retirement", before: true, truncate: true},
		},
	},
	"identity_sso_user_anonymization": {
		1: {
			{table: "sso_user_anonymize_acknowledgements", name: "sso_user_anonymize_acknowledgement_guard", function: "keep_sso_user_anonymize_acknowledgement", before: true, row: true, update: true, del: true},
		},
	},
	"identity_user_anon_phone_reset_req_progress": {
		1: {
			{table: "user_anonymize_consumers", name: "identity_phone_reset_request_output_progress_insert", function: "guard_phone_reset_request_output_progress", before: true, row: true, insert: true},
		},
	},
	"identity_user_anonymization_applications": {
		1: {
			{table: "user_anonymize_consumer_applications", name: "user_anonymize_consumer_application_guard", function: "keep_user_anonymize_consumer_application", before: true, row: true, update: true, del: true},
		},
	},
	"identity_user_anonymization_ph_reset_progress": {
		1: {
			{table: "user_anonymize_consumers", name: "identity_phone_reset_completion_output_progress_insert", function: "guard_phone_reset_completion_output_progress", before: true, row: true, insert: true},
		},
	},
	"identity_user_anonymization_pw_change_progress": {
		1: {
			{table: "user_anonymize_consumers", name: "identity_password_change_output_progress_insert", function: "guard_password_change_output_progress", before: true, row: true, insert: true},
		},
	},
	"identity_user_anonymization_pw_reset_progress": {
		1: {
			{table: "user_anonymize_consumers", name: "identity_password_reset_completion_output_progress_insert", function: "guard_password_reset_completion_output_progress", before: true, row: true, insert: true},
		},
	},
	"identity_user_anonymization_reset_req_progress": {
		1: {
			{table: "user_anonymize_consumers", name: "identity_password_reset_request_output_progress_insert", function: "guard_password_reset_request_output_progress", before: true, row: true, insert: true},
		},
	},
}

// withHistoryTriggerGuards adds historyTriggerGuards to the composed catalog.
func withHistoryTriggerGuards(catalog []migrationHistory) []migrationHistory {
	for i := range catalog {
		byVersion, ok := historyTriggerGuards[catalog[i].namespace]
		if !ok {
			continue
		}
		guards := slices.Clone(catalog[i].guards)
		for _, version := range slices.Sorted(maps.Keys(byVersion)) {
			if _, composed := catalog[i].owners[version]; composed {
				guards = append(guards, migrationGuard{version: version, schema: "identity", triggers: byVersion[version]})
			}
		}
		catalog[i].guards = guards
	}
	return catalog
}
