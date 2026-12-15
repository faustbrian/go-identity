package organizationhttp

import (
	"encoding/json"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	organization "github.com/faustbrian/go-organization"
)

// Fields must come from the bounded, duplicate-rejecting RequestDecoder.
// Empty means explicit null, never an omitted selection or derived authority.
func decodeTeamActiveSelection(fields map[string]json.RawMessage) (organization.ID, error) {
	raw, present := fields["teamID"]
	var target *string
	if len(fields) != 1 || !present || json.Unmarshal(raw, &target) != nil {
		return "", identityhttp.ErrInvalidInput
	}
	if target == nil {
		return "", nil
	}

	// The public organization.TeamID contract uses the kernel's canonical
	// nonzero 128-bit encoding; parsing its grammar grants no subject authority.
	if _, err := identity.ParseSubjectID(*target); err != nil {
		return "", identityhttp.ErrInvalidInput
	}
	return organization.ID(*target), nil
}

func teamActiveSelectionFields() ([]string, map[string]any) {
	id := map[string]any{
		"type": "string", "minLength": 22, "maxLength": 22,
		"pattern": "^[A-Za-z0-9_-]{21}[AQgw]$",
		"not":     map[string]any{"const": "AAAAAAAAAAAAAAAAAAAAAA"},
	}
	return []string{"teamID"}, map[string]any{
		"teamID": map[string]any{"anyOf": []any{id, map[string]any{"type": "null"}}},
	}
}
