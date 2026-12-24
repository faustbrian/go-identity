package organizationhttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
	organization "github.com/faustbrian/go-organization"
)

func operationWire(op organization.Operation) *identityhttp.WireOperation {
	return operationWireWithFields(op, nil, nil)
}

func operationWireWithFields(op organization.Operation, fields *OrganizationFieldsConfig, teamFields *TeamFieldsConfig) *identityhttp.WireOperation {
	text := func(min, max int) any { return map[string]any{"type": "string", "minLength": min, "maxLength": max} }
	object := func(required []string, properties map[string]any) any {
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": properties}
	}
	version := func(min uint64) any {
		return map[string]any{"type": "integer", "minimum": min, "maximum": ^uint64(0), "description": "Exact unsigned decimal integer, including the terminal durable version."}
	}
	// Root validOperationVersions requires expected versions to leave room for
	// a successor. Actual durable receipts and reads may contain MaxUint64.
	requestVersion := func(min uint64) any {
		return map[string]any{"type": "integer", "minimum": min, "maximum": ^uint64(0) - 1, "description": "Advanceable expected version; exact unsigned decimal integer. Fractions, exponent notation and overflow are rejected."}
	}
	id := text(1, 128)
	command := map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{21}[AQgw]$", "not": map[string]any{"const": "AAAAAAAAAAAAAAAAAAAAAA"}}
	errorCode := map[string]any{"type": "string", "enum": []string{"invalid_request", "forbidden", "last_owner", "conflict", "limit_exceeded", "hold_uninitialized", "unavailable", "in_progress", "rate_limited", "not_found", "method_not_allowed", "misdirected_request", "https_required"}}
	member := object([]string{"userID", "role", "version"}, map[string]any{"userID": id, "role": map[string]any{"enum": []string{"owner", "administrator", "member"}, "type": "string"}, "version": version(1)})
	org := object([]string{"id", "name", "slug", "version"}, map[string]any{"id": id, "name": text(1, 256), "slug": text(1, 63), "version": version(1)})
	readFields := map[string]any{"organization": org, "membership": member}
	readRequired := []string{"organization", "membership"}
	roleStatements := map[string]any{"type": "array", "maxItems": 64, "uniqueItems": true, "items": object([]string{"permissionID", "resourceID", "effect"}, map[string]any{"permissionID": id, "resourceID": id, "effect": map[string]any{"type": "string", "enum": []string{"allow", "deny"}}})}
	role := object([]string{"id", "name", "version", "statements"}, map[string]any{"id": id, "name": text(1, 256), "version": version(1), "statements": roleStatements})
	if op == organization.ListMembers {
		readRequired = append(readRequired, "members")
		readFields["members"] = map[string]any{"type": "array", "maxItems": 100, "items": member}
		readFields["nextCursor"] = id
	}
	scope := object([]string{"commandID", "tenantID", "userID", "actorID", "actorKind", "operationID", "recordID", "policyID", "policyVersion", "schemaID", "schemaVersion", "correlationID"}, map[string]any{"commandID": command, "tenantID": id, "userID": id, "actorID": id, "actorKind": map[string]any{"const": "user"}, "operationID": map[string]any{"const": string(op)}, "recordID": id, "policyID": id, "policyVersion": version(1), "schemaID": id, "schemaVersion": version(1), "correlationID": id})
	mutationFields := map[string]any{"committed": map[string]any{"type": "boolean"}, "commitOutcome": map[string]any{"enum": []string{"none", "committed", "not_committed", "unknown", "conflict", "in_progress"}, "type": "string"}, "commandID": command, "organizationID": id, "memberID": id, "beforeVersion": version(0), "afterVersion": version(1), "recovery": scope, "error": errorCode}
	mutationRequired := []string{"commandID", "organizationID", "memberID", "afterVersion", "recovery"}
	if op == organization.ActiveSet {
		delete(mutationFields, "organizationID")
		mutationRequired = []string{"commandID", "memberID", "beforeVersion", "afterVersion", "recovery"}
	}
	if teamCRUDMutation(op) || roleCRUDMutation(op) {
		delete(mutationFields, "memberID")
		mutationRequired = []string{"commandID", "organizationID", "beforeVersion", "afterVersion", "recovery"}
	}
	if op == organization.InvitationSend {
		delete(mutationFields, "memberID")
		mutationFields["invitationID"] = id
		mutationFields["invitation"] = invitationViewSchema()
		mutationFields["deliveryState"] = map[string]any{"type": "string", "enum": []string{"queued", "attempting", "accepted", "delivered", "rejected", "bounced", "cancelled", "unknown", "retry_wait", "expired", "exhausted", "superseded", "transient_failure"}, "description": "Current authorized delivery observation; queued is local durable admission and accepted is provider acceptance, neither confirms delivery."}
		mutationRequired = []string{"commandID", "organizationID", "invitationID", "afterVersion", "recovery", "invitation", "deliveryState"}
	}
	if op == organization.InvitationAccept {
		mutationFields["invitationID"] = id
		mutationRequired = append(mutationRequired, "invitationID")
	}
	if op == organization.InvitationResend {
		delete(mutationFields, "memberID")
		mutationFields["invitationID"] = id
		mutationFields["deliveryState"] = map[string]any{"type": "string", "enum": []string{"queued", "attempting", "accepted", "delivered", "rejected", "bounced", "cancelled", "unknown", "retry_wait", "expired", "exhausted", "superseded", "transient_failure"}, "description": "Authorized observation of this original command's delivery, not the latest successor. Queued is local admission, accepted is provider acceptance, neither confirms delivery. Absent on observation failure; unknown never authorizes redispatch."}
		mutationRequired = []string{"commandID", "organizationID", "invitationID", "beforeVersion", "afterVersion", "recovery", "deliveryState"}
	}
	if op == organization.InvitationCancel || op == organization.InvitationReject || op == organization.InvitationExpire {
		delete(mutationFields, "memberID")
		mutationFields["invitationID"] = id
		state := "cancelled"
		if op == organization.InvitationReject {
			state = "rejected"
		}
		if op == organization.InvitationExpire {
			state = "expired"
		}
		mutationFields["state"] = map[string]any{"type": "string", "const": state}
		mutationRequired = []string{"commandID", "organizationID", "invitationID", "beforeVersion", "afterVersion", "recovery", "state"}
	}
	if op == organization.Delete {
		mutationFields["cascade"] = object([]string{"cascadeID", "generation", "status"}, map[string]any{"cascadeID": command, "generation": version(1), "status": map[string]any{"type": "string", "const": "deletion-pending"}})
		mutationRequired = append(mutationRequired, "beforeVersion", "cascade")
	}
	mutation := object([]string{"committed", "commitOutcome"}, mutationFields)
	errorSchema := object([]string{"error"}, map[string]any{"error": errorCode})
	failure := any(errorSchema)
	success := object(readRequired, readFields)
	if op == organization.ActiveRoleGet {
		success = activeRoleResponseSchema(role)
	}
	if op == organization.ActiveMemberGet {
		success = map[string]any{"oneOf": []any{
			object([]string{"selected", "membership"}, map[string]any{"selected": map[string]any{"const": false}, "membership": map[string]any{"type": "null"}}),
			object([]string{"selected", "membership"}, map[string]any{"selected": map[string]any{"const": true}, "membership": member}),
		}}
	}
	if op == organization.ActiveGet {
		success = map[string]any{"oneOf": []any{
			object([]string{"selected", "organization"}, map[string]any{"selected": map[string]any{"const": false}, "organization": map[string]any{"type": "null"}}),
			object([]string{"selected", "organization"}, map[string]any{"selected": map[string]any{"const": true}, "organization": org}),
		}}
	}
	if op == organization.CheckPermission {
		success = object([]string{"decision", "organizationVersion"}, map[string]any{"decision": map[string]any{"type": "string", "enum": []string{"allow", "deny"}}, "organizationVersion": version(1)})
	}
	if op == organization.GetDynamicRole {
		success = object([]string{"organizationVersion", "role"}, map[string]any{"organizationVersion": version(1), "role": role})
	}
	if op == organization.ListDynamicRoles {
		success = object([]string{"organizationVersion", "roles"}, map[string]any{"organizationVersion": version(1), "roles": map[string]any{"type": "array", "maxItems": 100, "items": role}, "nextCursor": id})
	}
	if op == organization.SlugAvailable {
		success = object([]string{"available"}, map[string]any{"available": map[string]any{"type": "boolean"}})
	}
	if op == organization.ListOrganizations {
		success = object([]string{"organizations"}, map[string]any{"organizations": map[string]any{"type": "array", "maxItems": 200, "items": org}, "nextCursor": map[string]any{"type": "string", "minLength": 1, "maxLength": 512, "pattern": "^[A-Za-z0-9_-]+$"}})
	}
	if op == organization.ListMyTeams || op == organization.ListTeams {
		team := object([]string{"id", "name", "version"}, map[string]any{"id": id, "name": text(1, 256), "version": version(1)})
		success = object([]string{"organizationVersion", "teams"}, map[string]any{"organizationVersion": version(1), "teams": map[string]any{"type": "array", "maxItems": 100, "items": team}, "nextCursor": id})
	}
	if op == organization.ListTeamMembers {
		binding := object([]string{"userID", "version", "organizationMemberVersion"}, map[string]any{"userID": id, "version": version(1), "organizationMemberVersion": version(1)})
		success = object([]string{"organizationVersion", "teamVersion", "members"}, map[string]any{"organizationVersion": version(1), "teamVersion": version(1), "members": map[string]any{"type": "array", "maxItems": 100, "items": binding}, "nextCursor": id})
	}
	if selectedMutation(op) {
		failure = map[string]any{"oneOf": []any{errorSchema, mutation}}
		success = map[string]any{"allOf": []any{
			mutation,
			map[string]any{
				"required":   mutationRequired,
				"properties": map[string]any{"committed": map[string]any{"const": true}, "commitOutcome": map[string]any{"const": "committed"}},
				"not":        map[string]any{"required": []string{"error"}},
			},
		}}
	}
	responses := map[string]any{}
	for _, status := range []string{"200", "400", "403", "404", "405", "409", "421", "429", "503"} {
		schema := failure
		if status == "200" {
			schema = success
		}
		responses[status] = map[string]any{"description": "Bounded no-store JSON. Original command outcome and safe recovery correlation grant no authority; no credentials or redirects are issued.", "content": map[string]any{"application/json": map[string]any{"schema": schema}}}
	}
	responses["429"].(map[string]any)["headers"] = map[string]any{"Retry-After": map[string]any{"description": "Bounded ceiling seconds for a known audited rate rejection; no automatic retry.", "schema": map[string]any{"type": "string", "pattern": "^[0-9]+$"}}}
	description := "Explicit bearer-only organization profile. Exactly one Authorization Bearer credential; cookies never supply fallback authority. Exact HTTPS host-mapped tenant and trusted full client IP; closed bounded JSON/query and no identity, tenant, actor or command override. Current native authorization/protected effects remain with the organization owner. Features are independently selected; no browser or active-team workflow. "
	if op == organization.InvitationAccept {
		description = "Explicit bearer-only one-time invitation acceptance. Exactly one Authorization Bearer session and HTTPS mapped tenant are mandatory; ambient cookies provide no authority. Current native recipient/session/verified identifier, exact invitation/organization versions and signed original capability are required. Canonical rate.secret charges trusted IP10/10m, authenticated subject10/10m and original challenge5/signed lifetime before the same native preparation executes. Membership, one-use proof, scoped authority, audit and lifecycle effects commit atomically. Preserve the caller-known original command ID. Re-posting a consumed proof is not original-outcome recovery; use the safe returned binding and organization through the direct current-authorized native recovery API. A bare command ID is insufficient after complete response loss. No automatic retry, recovery route, refreshed validity, credential or delivery is provided. "
	} else if selectedMutation(op) && !safeRateMutation(op) {
		description += "Canonical shared rate.admin atomically charges actor30/minute, tenant100/minute and trustedIP60/minute; denial/outage fails closed with mandatory secret-free auditing. "
	} else if op == organization.InvitationReject {
		description = "Explicit bearer-only intended-recipient rejection with canonical rate.safe admission. Exact HTTPS host-mapped tenant, current verified recipient/session and exact organization/invitation versions are mandatory. IP100/minute and tenant-scoped subject300/minute counters are shared with other safe routes; known shared-store unavailability retains the canonical bounded IP20/minute emergency policy with required degradation recording. No manager, membership, proof or organization-read permission substitutes for recipient authority. "
	} else if op == organization.LeaveMember {
		description += "Canonical rate.safe applies before the native protected self-leave mutation; no post-departure membership read, session refresh or positive authority cache. "
	} else if op == organization.ActiveSet {
		description += "Canonical rate.safe applies before the native protected selection. The authenticated password bearer fixes the exact session. Null explicitly clears. The original receipt does not assert current selection. "
	} else {
		description += "Canonical rate.safe applies before the current authorized primary read; no session refresh or positive authority cache. "
	}
	parameters := []any{}
	definition := map[string]any{"operationId": string(op), "security": []any{map[string]any{"OrganizationBearer": []string{}}}, "responses": responses}
	if op == organization.ActiveSet || op == organization.Create || op == organization.Update || op == organization.AddMember || op == organization.UpdateMember || op == organization.InvitationSend || op == organization.InvitationResend || op == organization.OwnerTransfer || lifecycleOperation(op) || deletionOperation(op) || op == organization.AddTeamMember || teamCRUDKeyed(op) || roleCRUDKeyed(op) {
		description += "Exactly one unchanged Idempotency-Key header is required. Owner-allocated command identity and original keyed recovery never rebuild authority, renew deadlines or resubmit unknown work. "
		parameters = append(parameters, map[string]any{"name": "Idempotency-Key", "in": "header", "required": true, "schema": map[string]any{"type": "string", "minLength": 1, "maxLength": 256, "pattern": "^[!#$%&'*+.^_`|~A-Za-z0-9-]+$", "writeOnly": true}})
	} else {
		description += "Idempotency-Key and all alternate request-key channels are forbidden. "
	}
	if selectedMutation(op) {
		var fields map[string]any
		var required []string
		if op == organization.ActiveSet {
			required = []string{"organizationID"}
			fields = map[string]any{"organizationID": map[string]any{"anyOf": []any{id, map[string]any{"type": "null"}}}}
		} else if roleCRUDMutation(op) {
			required = []string{"organizationID", "roleID", "organizationVersion"}
			fields = map[string]any{"organizationID": id, "roleID": id, "organizationVersion": requestVersion(1)}
			if op != organization.CreateDynamicRole {
				required = append(required, "roleVersion")
				fields["roleVersion"] = requestVersion(1)
			}
			if op != organization.DeleteDynamicRole {
				required = append(required, "name", "statements")
				fields["name"] = text(1, 256)
				fields["statements"] = map[string]any{"type": "array", "maxItems": 64, "uniqueItems": true, "items": object([]string{"permissionID", "resourceID", "effect"}, map[string]any{"permissionID": id, "resourceID": id, "effect": map[string]any{"type": "string", "enum": []string{"allow", "deny"}}}), "description": "Complete ordered statements; empty grants nothing. Native canonical encoding is bounded to 8192 bytes and the native catalog rejects unknown permissions. Conditions and wildcards are not selected."}
			}
			description += "Custom-role creation/replacement preserve the original key and exact organization/role epochs. Natural terminal deletion requires actual original correlated history, not absence. Native current manager/role-write/query authority, immutable permission catalog, deny precedence and atomic effects remain authoritative. Statement effects are explicit allow/deny, never default or numeric grants. Receipt epochs describe the organization policy transition, not role versions or current authority; no membership projection is invented. Unknown never permits redispatch. "
		} else if teamCRUDMutation(op) {
			required = []string{"organizationID", "teamID", "organizationVersion"}
			fields = map[string]any{"organizationID": id, "teamID": id, "organizationVersion": requestVersion(1)}
			if op != organization.CreateTeam {
				required = append(required, "teamVersion")
				fields["teamVersion"] = requestVersion(1)
			}
			if op != organization.DeleteTeam {
				required = append(required, "name")
				fields["name"] = text(1, 256)
			}
			description += "Team creation and bounded-name replacement preserve the caller's original key and exact native IDs/epochs. Terminal deletion is naturally repeatable only from original correlated effects and receipts, never inferred from an absent team. Current native manager/team-write/query authority and atomic effects remain mandatory. Rename preserves membership; deletion retires the team ID and denies retained bindings without per-member fan-out. Receipt versions are organization policy epochs, not team/binding versions; no member projection or post-mutation read is invented. Unknown never permits redispatch. "
		} else if teamMembershipMutation(op) {
			minimum := uint64(0)
			if op == organization.RemoveTeamMember {
				minimum = 1
			}
			required = []string{"organizationID", "teamID", "userID", "organizationVersion", "teamVersion", "organizationMemberVersion", "membershipVersion"}
			fields = map[string]any{"organizationID": id, "teamID": id, "userID": id, "organizationVersion": requestVersion(1), "teamVersion": requestVersion(1), "organizationMemberVersion": version(1), "membershipVersion": requestVersion(minimum)}
			description += "Team membership uses exact organization/team/admission/binding versions and current native team-write authority, not an unrelated organization-read permission. Add is original-keyed; remove is naturally repeatable only from actual original correlated history, never an absent binding. Organization readmission cannot revive old team rights. The receipt before/after versions are organization policy epochs, not team/binding epochs; it is historical outcome, not current authority. Unknown never authorizes redispatch; no post-mutation read is performed. "
		} else if op == organization.Create {
			required = []string{"name", "slug"}
			fields = map[string]any{"name": text(1, 256), "slug": map[string]any{"type": "string", "minLength": 1, "maxLength": 63, "pattern": "^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$"}}
		} else if op == organization.Update {
			required = []string{"organizationID", "organizationVersion", "name", "slug"}
			fields = map[string]any{"organizationID": id, "organizationVersion": requestVersion(1), "name": text(1, 256), "slug": map[string]any{"type": "string", "minLength": 1, "maxLength": 63, "pattern": "^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$"}}
		} else if op == organization.LeaveMember {
			required = []string{"organizationID", "organizationVersion"}
			fields = map[string]any{"organizationID": id, "organizationVersion": requestVersion(1)}
			description += "Naturally repeatable self-leave uses shared rate.safe admission, never administrator admission. The current verified human is the target; no user, member version, command ID, key or proof override is accepted. Native current policy, last-owner protection and atomic effects remain authoritative. Matching repeats return actual original metadata after departure, never infer success from absence or remove a readmitted membership. An unknown outcome requires reconciliation, not automatic replay. No post-leave membership read or HTTP recovery route is added. "
		} else if op == organization.OwnerTransfer {
			required = []string{"organizationID", "targetUserID", "organizationVersion", "sourceVersion", "targetVersion", "proofID"}
			fields = map[string]any{"organizationID": id, "targetUserID": id, "organizationVersion": requestVersion(1), "sourceVersion": requestVersion(1), "targetVersion": requestVersion(1), "proofID": map[string]any{"type": "string", "minLength": 22, "maxLength": 128, "pattern": "^[!-~]+$", "writeOnly": true}}
			description += "Current authenticated owner transfers to an existing active member using an original action-bound password proof. ProofID selects the retained native record, not a submitted proof projection. Native current/fresh first-use and factor policy, atomic one-use proof/role/authority/audit effects and last-owner safety are mandatory. Original-key retries may use a fresh current session and retained original proof without renewing mutation authority; preserve safe original recovery metadata on unknown outcomes. No source actor, command or tenant override, automatic retry or post-transfer read is added. "
		} else if lifecycleOperation(op) {
			required = []string{"organizationID", "organizationVersion", "reason", "proofID"}
			fields = map[string]any{"organizationID": id, "organizationVersion": requestVersion(1), "reason": map[string]any{"type": "string", "minLength": 1, "maxLength": 64, "pattern": "^[!-~]+$"}, "proofID": map[string]any{"type": "string", "minLength": 22, "maxLength": 128, "pattern": "^[!-~]+$", "writeOnly": true}}
			description += "Current owner and native signed password reauthentication for this exact archive or restore action are required for fresh execution. ProofID selects an original retained record, never a submitted proof projection. Original-key retries recover only original history under current authority and may use a fresh session without renewing the proof. Archive atomically denies local organization authority and cancels pending invitations; fresh restore admits surviving local rights without reviving terminal grants. The receipt proves only local command outcome, not asynchronous external cascade completion, application write disablement or hard deletion. External SSO/SCIM/integration links are not selected by this profile. No automatic retry, HTTP recovery route or post-transition active-organization read is added. "
		} else if op == organization.Delete {
			required = []string{"organizationID", "organizationVersion", "planDigest", "reason", "proofID"}
			fields = map[string]any{"organizationID": id, "organizationVersion": requestVersion(1), "planDigest": planDigestSchema(), "reason": map[string]any{"type": "string", "minLength": 1, "maxLength": 64, "pattern": "^[!-~]+$"}, "proofID": map[string]any{"type": "string", "minLength": 22, "maxLength": 128, "pattern": "^[!-~]+$", "writeOnly": true}}
			description += "Current owner and a fresh native signed password reauthentication for identity.organization.delete are required. PlanDigest cites a plan retained by identity.organization.deletion-plan for this archived organization at this exact version; any current owner may cite it. Admission requires the elapsed restoration window, no pending deletion and an initialized, unplaced legal hold, and atomically consumes the proof, advances the organization version and admits the generation-bound cascade as deletion-pending. A placed hold is forbidden; an uninitialized hold is hold_uninitialized until the privacy administrator initializes it; a stale or unknown plan is a conflict. The organization stays archived; terminal deletion is a separate closure. Original-key retries return the original outcome. "
		} else if op == organization.InvitationSend {
			required = []string{"organizationID", "organizationVersion", "recipientUserID", "recipientIdentifierID"}
			fields = map[string]any{"organizationID": id, "organizationVersion": version(1), "recipientUserID": id, "recipientIdentifierID": id}
			description += "Exact verified recipient selection, never a submitted email address or claimed actor. The native owner allocates invitation/command IDs and atomically queues encrypted proof delivery. Matching keys recover original metadata only. A successful current read returns invitation and delivery status; if that read fails, the original committed outcome remains explicit without current metadata. No proof or delivery effect ID is exported. "
		} else if op == organization.InvitationExpire {
			required = []string{"organizationID", "organizationVersion", "invitationID", "invitationVersion", "reason"}
			fields = map[string]any{"organizationID": id, "organizationVersion": requestVersion(1), "invitationID": id, "invitationVersion": requestVersion(1), "reason": text(1, 64)}
			description += "Expiry is naturally repeatable for exact original organization/invitation versions and a reason registered by the native owner. Current manager/session/action policy, atomic proof invalidation, audit and outbox remain native. No client key, caller command or recipient proof is accepted. Only actual matching original history proves a previous expiry; terminal state alone is not success. Unknown never authorizes automatic redispatch. The safe terminal state is absent on errors, including late known commitment. "
		} else if op == organization.InvitationReject {
			required = []string{"organizationID", "organizationVersion", "invitationID", "invitationVersion"}
			fields = map[string]any{"organizationID": id, "organizationVersion": requestVersion(1), "invitationID": id, "invitationVersion": requestVersion(1)}
			description += "The native owner allocates and atomically commits the original rejection command. Natural repeats recover only actual original metadata under current recipient/session authority, never inferred from a terminal or absent row. Unknown outcomes require reconciliation, never automatic redispatch. No caller command, key, proof, membership or delivery projection is accepted or issued. "
		} else if op == organization.InvitationCancel {
			required = []string{"organizationID", "organizationVersion", "invitationID", "invitationVersion"}
			fields = map[string]any{"organizationID": id, "organizationVersion": requestVersion(1), "invitationID": id, "invitationVersion": requestVersion(1)}
			description += "Cancellation requires current native owner or administrator invitation permission, not recipient credentials or organization-read permission. The native owner allocates the original command and atomically terminally revokes the exact pending invitation. Matching natural repeats disclose only actual original metadata under current authority; missing or cancelled rows alone never prove success. Original committed state is returned without a membership, recipient or delivery read. Unknown outcomes require reconciliation, never automatic redispatch. "
		} else if op == organization.InvitationResend {
			required = []string{"organizationID", "organizationVersion", "invitationID", "invitationVersion"}
			fields = map[string]any{"organizationID": id, "organizationVersion": version(1), "invitationID": id, "invitationVersion": map[string]any{"type": "integer", "minimum": 1, "maximum": ^uint64(0) - 2, "description": "Exact advanceable invitation version leaving room for successor issuance and its terminal transition. Fractions, exponent notation and overflow are rejected."}}
			description += "Resend requires current native owner or administrator authority for the exact pending invitation; recipient, member role and original exclusive expiry cannot be overridden or renewed. The sole native command atomically supersedes the predecessor proof and enqueues one encrypted successor. Matching keys never reprepare, regenerate or redispatch, including unknown outcomes. Returns the original command's authorized delivery state, not a latest-invitation read; status/authority failure retains known commitment without delivery observation. No proof, delivery effect identity, address or new command selector is accepted or exported. "
		} else if op == organization.InvitationAccept {
			required = []string{"commandID", "organizationID", "invitationID", "organizationVersion", "invitationVersion", "token"}
			fields = map[string]any{"commandID": command, "organizationID": id, "invitationID": id, "organizationVersion": version(1), "invitationVersion": version(1), "token": map[string]any{"type": "string", "minLength": 32, "maxLength": 4096, "writeOnly": true}}
		} else {
			required = []string{"organizationID", "userID", "organizationVersion", "memberVersion"}
			minimum := uint64(0)
			if op == organization.RemoveMember || op == organization.UpdateMember {
				minimum = 1
			}
			fields = map[string]any{"organizationID": id, "userID": id, "organizationVersion": requestVersion(1), "memberVersion": requestVersion(minimum)}
			if op == organization.AddMember || op == organization.UpdateMember {
				required = append(required, "role")
				fields["role"] = map[string]any{"type": "string", "enum": []string{"owner", "administrator", "member"}}
			}
		}
		definition["requestBody"] = map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": object(required, fields)}}}
		if op == organization.RemoveMember {
			description += "Removal is naturally repeatable at exact organization/member versions, not keyed. Only an actual matching original durable effect and current-authorized native receipt prove a prior removal; absence or a tombstone alone is never success. Last-owner denial is distinct. "
		}
	} else if op == organization.ActiveRoleGet {
		description += "Reads only the current authenticated password bearer's exact selected-member role display under the native GetActiveRole action policy. No caller-supplied selector. Explicit none is distinct from denied or unavailable authority. At most 32 identities including the static role and 128 total custom statements; overflow fails without truncation. The static role identifies the deployed policy, not implicit application grants. Custom statements preserve each permission, exact resource and explicit allow/deny effect; no binding-source provenance is inferred. Epochs and roles are display metadata, not permission decisions or a reusable lease; CheckPermission remains authoritative per resource. "
	} else if op == organization.ActiveGet || op == organization.ActiveMemberGet {
		description += "Reads only the current authenticated password bearer's exact session under native selection policy. Explicit none is distinct from denied or unavailable authority. No caller-supplied selector. "
	} else if op == organization.CheckPermission {
		for _, name := range []string{"organizationID", "action", "resourceType", "resourceID"} {
			parameters = append(parameters, map[string]any{"name": name, "in": "query", "required": true, "schema": id})
		}
		parameters = append(parameters, map[string]any{"name": "organizationVersion", "in": "query", "required": true, "schema": version(1), "description": "Canonical positive unsigned decimal current policy epoch; this read does not advance it."})
		description += "Native current authenticated-member permission evaluation at an exact organization policy epoch. Explicit allow/deny only; static management roles grant no implicit application access. Native current direct/team membership, catalog and deny precedence remain authoritative. No actor/tenant/context override, wildcard, authority refresh or cached-allow lease. "
	} else if roleReadOperation(op) {
		parameters = append(parameters, map[string]any{"name": "organizationID", "in": "query", "required": true, "schema": id})
		if op == organization.GetDynamicRole {
			parameters = append(parameters, map[string]any{"name": "roleID", "in": "query", "required": true, "schema": id})
		} else {
			parameters = append(parameters, map[string]any{"name": "limit", "in": "query", "required": true, "schema": map[string]any{"type": "integer", "minimum": 1, "maximum": 100}, "description": "Required canonical unsigned decimal; no default, leading zeros, sign or exponent."}, map[string]any{"name": "cursor", "in": "query", "required": false, "schema": id})
		}
		description += "Current native manager/role-read/session authority governs exact custom-role metadata or a bounded ID-keyset page. Statements preserve native order and explicit allow/deny effects; empty grants nothing. Static roles, target binding discovery and arbitrary actor/tenant selection are not exposed. Organization and role epochs are observed metadata, never grants or reusable authority. No partial page, cached allow, session refresh or post-dispatch authority renewal. "
	} else if teamPageRead(op) {
		parameters = append(parameters, map[string]any{"name": "organizationID", "in": "query", "required": true, "schema": id}, map[string]any{"name": "limit", "in": "query", "required": true, "schema": map[string]any{"type": "integer", "minimum": 1, "maximum": 100}, "description": "Required canonical unsigned decimal; no default, leading zeros, sign or exponent."}, map[string]any{"name": "cursor", "in": "query", "required": false, "schema": id})
		if op == organization.ListTeamMembers {
			parameters = append(parameters, map[string]any{"name": "teamID", "in": "query", "required": true, "schema": id})
		}
		description += "Current native team/member policy and exact active organization admission govern every page. List requires current manager/team-read authority; list-mine derives the user only from the verified session; member-list requires the selected exact team. Bytewise ID cursor is an exclusive locator, never authority or a snapshot. No user override, partial page on authority failure, session refresh or positive grant cache. "
	} else if op == organization.ListOrganizations {
		parameters = append(parameters,
			map[string]any{"name": "limit", "in": "query", "required": true, "schema": map[string]any{"type": "integer", "minimum": 1, "maximum": 200}, "description": "Required canonical unsigned decimal; no default, leading zeros, sign or exponent."},
			map[string]any{"name": "cursor", "in": "query", "required": false, "schema": map[string]any{"type": "string", "minLength": 1, "maxLength": 512, "pattern": "^[A-Za-z0-9_-]+$"}})
		description += "Lists only the current authenticated human's active organizations under current membership and per-organization policy. No arbitrary user, tenant or organization selector. Bytewise organization-ID order and an unchanged native continuation are not a snapshot: earlier additions require restarting. Omit cursor to start; no default limit. Authority errors disclose no partial page. "
	} else if op == organization.SlugAvailable {
		parameters = append(parameters, map[string]any{"name": "slug", "in": "query", "required": true, "schema": map[string]any{"type": "string", "minLength": 1, "maxLength": 63, "pattern": "^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$"}})
		description += "An authenticated human may check one tenant-local candidate without organization membership or management permission. Returns only advisory availability, including retained archived occupancy; no reservation or later create/update guarantee, organization ID or metadata. "
	} else {
		parameters = append(parameters, map[string]any{"name": "organizationID", "in": "query", "required": true, "schema": id})
		if op == organization.ListMembers {
			parameters = append(parameters, map[string]any{"name": "cursor", "in": "query", "required": false, "schema": id}, map[string]any{"name": "limit", "in": "query", "required": false, "schema": map[string]any{"type": "integer", "minimum": 1, "maximum": 100, "default": 100}})
		}
	}
	definition["parameters"], definition["description"] = parameters, description
	if fields != nil {
		organizationFieldsWireDefinition(definition, op, fields.Profile)
	}
	if teamFields != nil {
		teamFieldsWireDefinition(definition, op, teamFields.Profile)
	}
	wire, _ := json.Marshal(definition)
	return &identityhttp.WireOperation{Definition: wire}
}

func planDigestSchema() map[string]any {
	return map[string]any{"type": "string", "minLength": 43, "maxLength": 43, "pattern": "^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$", "description": "Unpadded base64url of the 32-byte cascade plan digest returned by identity.organization.deletion-plan."}
}

// deletionPlanWire describes identity.organization.deletion-plan.
func deletionPlanWire() *identityhttp.WireOperation {
	object := func(required []string, properties map[string]any) any {
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": properties}
	}
	id := map[string]any{"type": "string", "minLength": 1, "maxLength": 128}
	cascade := map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{21}[AQgw]$"}
	version := map[string]any{"type": "integer", "minimum": 1, "maximum": ^uint64(0)}
	instant := map[string]any{"type": "string", "format": "date-time"}
	errorCode := map[string]any{"type": "string", "enum": []string{"invalid_request", "forbidden", "conflict", "unavailable", "rate_limited", "not_found", "method_not_allowed", "misdirected_request", "https_required"}}
	failure := object([]string{"error"}, map[string]any{"error": errorCode})
	success := object([]string{"organizationID", "organizationVersion", "cascadeID", "generation", "planDigest", "archivedAt", "restoreEligibleAt"}, map[string]any{"organizationID": id, "organizationVersion": version, "cascadeID": cascade, "generation": map[string]any{"type": "integer", "const": 1}, "planDigest": planDigestSchema(), "archivedAt": instant, "restoreEligibleAt": instant})
	responses := map[string]any{}
	for _, status := range []string{"200", "400", "403", "404", "405", "409", "421", "429", "503"} {
		schema := failure
		if status == "200" {
			schema = success
		}
		responses[status] = map[string]any{"description": "Bounded no-store JSON. Retained plan metadata grants no authority; no credentials or redirects are issued.", "content": map[string]any{"application/json": map[string]any{"schema": schema}}}
	}
	responses["429"].(map[string]any)["headers"] = map[string]any{"Retry-After": map[string]any{"description": "Bounded ceiling seconds for a known audited rate rejection; no automatic retry.", "schema": map[string]any{"type": "string", "pattern": "^[0-9]+$"}}}
	request := object([]string{"organizationID", "organizationVersion", "proofID"}, map[string]any{"organizationID": id, "organizationVersion": map[string]any{"type": "integer", "minimum": 1, "maximum": ^uint64(0) - 1}, "proofID": map[string]any{"type": "string", "minLength": 22, "maxLength": 128, "pattern": "^[!-~]+$", "writeOnly": true}})
	definition := map[string]any{
		"operationId": string(DeletionPlan),
		"security":    []any{map[string]any{"OrganizationBearer": []string{}}},
		"description": "Explicit bearer-only retention of the generation-bound deletion cascade plan of an archived organization at its exact version, under the current owner, delete policy and a native signed password reauthentication for identity.organization.delete, which this route does not consume. Canonical rate.admin applies. Exactly one unchanged Idempotency-Key header is required: the cascade ID is derived from the tenant, organization and key, with generation 1, and a keyed retry returns the retained plan. The plan digest is what identity.organization.delete cites. Retention changes no organization state, reads no legal hold and admits no deletion; the restore-eligible time is when the restoration window ends. ",
		"parameters":  []any{map[string]any{"name": "Idempotency-Key", "in": "header", "required": true, "schema": map[string]any{"type": "string", "minLength": 1, "maxLength": 256, "pattern": "^[!#$%&'*+.^_`|~A-Za-z0-9-]+$", "writeOnly": true}}},
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": request}}},
		"responses":   responses,
	}
	wire, _ := json.Marshal(definition)
	return &identityhttp.WireOperation{Definition: wire}
}
