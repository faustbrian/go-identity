package organizationhttp

import (
	"context"
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
	organization "github.com/faustbrian/go-organization"
)

// MemberRolesUpdater owns member.update with an explicit custom role set and,
// optionally, team set. Current owner/administrator authority, the individual
// assign/revoke and team add/remove decisions, last-owner safety, epoch rules
// and original keyed recovery remain native-owned. Calls honor ctx and are
// concurrent-safe.
type MemberRolesUpdater interface {
	UpdateMemberRoles(context.Context, organization.MemberRolesUpdateOperationRequest, string) (organization.StoreResult, error)
}

func (in *requestInput) updateMemberRoles() organization.MemberRolesUpdateOperationRequest {
	return organization.MemberRolesUpdateOperationRequest{UpdateMemberOperationRequest: in.updateMember(), DynamicRoleIDs: in.memberRoleIDs, ReplaceTeams: in.memberTeams, TeamIDs: in.memberTeamIDs}
}

// decodeMemberRoleSets removes the optional dynamicRoleIDs and teamIDs members
// from a member.update body when a MemberRolesUpdater is selected. teamIDs is
// accepted only together with dynamicRoleIDs. Absent sets keep the
// static-only update. Native validation still owns canonical form and limits.
func decodeMemberRoleSets(in *requestInput, body map[string]json.RawMessage, selected bool) error {
	roles, hasRoles := body["dynamicRoleIDs"]
	teams, hasTeams := body["teamIDs"]
	if !hasRoles && !hasTeams {
		return nil
	}
	if !selected || !hasRoles {
		return identityhttp.ErrInvalidInput
	}
	delete(body, "dynamicRoleIDs")
	delete(body, "teamIDs")
	var err error
	if in.memberRoleIDs, err = decodeMemberIDSet(roles, organization.MaximumMemberDynamicRoles); err != nil {
		return err
	}
	// Sets are unordered: forward their canonical order so a reordered retry
	// carries the same intent.
	if in.memberRoleIDs, err = organization.CanonicalMemberRoleIDs(in.memberRoleIDs); err != nil {
		return identityhttp.ErrInvalidInput
	}
	in.memberRoleSet = true
	if hasTeams {
		if in.memberTeamIDs, err = decodeMemberIDSet(teams, organization.MaximumMemberTeams); err != nil {
			return err
		}
		if in.memberTeamIDs, err = organization.CanonicalMemberTeamIDs(in.memberTeamIDs); err != nil {
			return identityhttp.ErrInvalidInput
		}
		in.memberTeams = true
	}
	return nil
}

func decodeMemberIDSet(raw json.RawMessage, maximum int) ([]organization.ID, error) {
	var ids []string
	if string(raw) == "null" || json.Unmarshal(raw, &ids) != nil || ids == nil || len(ids) > maximum {
		return nil, identityhttp.ErrInvalidInput
	}
	out := make([]organization.ID, len(ids))
	for i, id := range ids {
		if !boundedID(id) {
			return nil, identityhttp.ErrInvalidInput
		}
		out[i] = organization.ID(id)
	}
	return out, nil
}

// memberRolesWire adds the optional role and team sets to the shared
// member.update request schema; responses and errors stay shared.
func memberRolesWire(fields *OrganizationFieldsConfig, teamFields *TeamFieldsConfig) (*identityhttp.WireOperation, error) {
	base := operationWireWithFields(organization.UpdateMember, fields, teamFields)
	var definition map[string]any
	if json.Unmarshal(base.Definition, &definition) != nil || definition == nil {
		return nil, identityhttp.ErrInvalidInput
	}
	body, ok := definition["requestBody"].(map[string]any)
	if !ok {
		return nil, identityhttp.ErrInvalidInput
	}
	content, ok := body["content"].(map[string]any)
	if !ok {
		return nil, identityhttp.ErrInvalidInput
	}
	media, ok := content["application/json"].(map[string]any)
	if !ok {
		return nil, identityhttp.ErrInvalidInput
	}
	schema, ok := media["schema"].(map[string]any)
	if !ok {
		return nil, identityhttp.ErrInvalidInput
	}
	properties, ok := schema["properties"].(map[string]any)
	if !ok {
		return nil, identityhttp.ErrInvalidInput
	}
	id := map[string]any{"type": "string", "minLength": 1, "maxLength": 128}
	properties["dynamicRoleIDs"] = map[string]any{"type": "array", "maxItems": organization.MaximumMemberDynamicRoles, "uniqueItems": true, "items": id, "description": "Optional complete set of the member's direct custom roles. An empty array ends every direct custom role. With an unchanged static role the member epoch is kept, so team, provider and directory grants keep granting; a static-role change starts a new epoch and ends them."}
	properties["teamIDs"] = map[string]any{"type": "array", "maxItems": organization.MaximumMemberTeams, "uniqueItems": true, "items": id, "description": "Optional complete set of the member's existing teams, accepted only together with dynamicRoleIDs. An empty array ends every team membership."}
	description, _ := definition["description"].(string)
	definition["description"] = description + "With dynamicRoleIDs the update also replaces the member's direct custom roles, and with teamIDs its teams, in the same original command; it then also needs the individual role assign/revoke and team add/remove decisions. Both sets are part of the original key's intent. "
	wire, err := json.Marshal(definition)
	if err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	return &identityhttp.WireOperation{Definition: wire}, nil
}
