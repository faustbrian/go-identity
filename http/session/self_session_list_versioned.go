package sessionhttp

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
)

// SelfSessionVersionedListOwner provides the same currently authorized,
// original-validity-bounded self-list admission as SelfSessionListOwner, with
// retained row versions from that one checked page. Versions are CAS inputs,
// never authority to act on a session. The borrowed owner honors cancellation,
// calls admission exactly once before page IO and supports concurrent requests.
type SelfSessionVersionedListOwner interface {
	ListVersionedWithAdmission(context.Context, session.ListRequest, func(context.Context, identity.UserID) error) (session.AdmittedVersionedListResult, error)
}

// NewVersionedSelfSessionListOperation explicitly enables the includeVersion
// request variant on the existing GET /v1/session/list route. Only exactly true
// selects the typed versioned owner; absent or false preserves the original
// closed display DTO and response bytes. Both owners must belong to the same
// native self-list service. No route, cookie, authority or quota is added.
func NewVersionedSelfSessionListOperation(c SelfSessionListConfig, versioned SelfSessionVersionedListOwner) (identityhttp.OperationDescriptor, error) {
	if adminStatusMissing(versioned) {
		return identityhttp.OperationDescriptor{}, identityhttp.ErrInvalidInput
	}
	return newSelfSessionListOperation(c, versioned)
}

type versionedSelfSessionListDevice struct {
	adminSessionListDevice
	Version string `json:"version"`
}

type versionedSelfSessionListResponse struct {
	Sessions   []versionedSelfSessionListDevice `json:"sessions"`
	NextCursor string                           `json:"nextCursor,omitempty"`
}

func (h selfSessionListHandler) writeVersionedPage(w http.ResponseWriter, ctx context.Context, input session.ListRequest, result session.AdmittedVersionedListResult, delivery *readDelivery) {
	delivery.valid = func() bool {
		now := h.now()
		return ctx.Err() == nil && !now.IsZero() && now.Before(result.AdmissionExpiresAt)
	}
	if !delivery.current() {
		writeAdminSessionListError(w, 503, "unavailable")
		return
	}
	if result.Sessions == nil || len(result.Sessions) > int(input.Limit) {
		writeAdminSessionListError(w, 503, "unavailable")
		return
	}
	// Reuse the closed display validation; the exact version remains paired with
	// its typed native row, never recovered by an identifier lookup or a reread.
	legacy := session.ListResult{NextCursor: result.NextCursor}
	legacy.Sessions = make([]session.Device, len(result.Sessions))
	for i, device := range result.Sessions {
		if device.Version == 0 {
			writeAdminSessionListError(w, 503, "unavailable")
			return
		}
		legacy.Sessions[i] = device.Device
	}
	page, valid := projectSelfSessionList(input, legacy)
	if !valid {
		writeAdminSessionListError(w, 503, "unavailable")
		return
	}
	out := versionedSelfSessionListResponse{Sessions: make([]versionedSelfSessionListDevice, len(page.Sessions)), NextCursor: page.NextCursor}
	for i, device := range page.Sessions {
		out.Sessions[i] = versionedSelfSessionListDevice{adminSessionListDevice: device, Version: strconv.FormatUint(uint64(result.Sessions[i].Version), 10)}
	}
	body, err := json.Marshal(out)
	if err != nil {
		writeAdminSessionListError(w, 503, "unavailable")
		return
	}
	response(w, 200, string(body))
}

func versionedSelfSessionListWire(cookie string) (*identityhttp.WireOperation, error) {
	wire := selfSessionListWire(cookie)
	var definition map[string]any
	if err := json.Unmarshal(wire.Definition, &definition); err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	definition["parameters"] = append(definition["parameters"].([]any), map[string]any{
		"name": "includeVersion", "in": "query", "schema": map[string]any{"type": "boolean", "default": false},
		"description": "Exactly true explicitly selects retained owned-session row versions for a later reauthorized CAS. Absent or false preserves the closed display-only response.",
	})
	response := definition["responses"].(map[string]any)["200"].(map[string]any)
	media := response["content"].(map[string]any)["application/json"].(map[string]any)
	page := media["schema"].(map[string]any)
	properties := page["properties"].(map[string]any)
	sessions := properties["sessions"].(map[string]any)
	device := sessions["items"].(map[string]any)
	versionedDevice := maps.Clone(device)
	versionedFields := maps.Clone(device["properties"].(map[string]any))
	versionedFields["version"] = map[string]any{"type": "string", "minLength": 1, "maxLength": 20, "pattern": "^[1-9][0-9]{0,19}$", "description": "Canonical positive base-10 uint64 retained primary session row version, at most 18446744073709551615; not authentication or action authority. A string preserves precision in browser clients."}
	versionedDevice["properties"] = versionedFields
	versionedDevice["required"] = append(append([]any(nil), device["required"].([]any)...), "version")
	versionedSessions := maps.Clone(sessions)
	versionedSessions["items"] = versionedDevice
	versionedProperties := maps.Clone(properties)
	versionedProperties["sessions"] = versionedSessions
	versionedPage := maps.Clone(page)
	versionedPage["properties"] = versionedProperties
	// An empty selected page has the same bytes as an empty display page, so
	// the closed variants intentionally overlap and require anyOf, not oneOf.
	media["schema"] = map[string]any{"anyOf": []any{page, versionedPage}}
	var err error
	wire.Definition, err = json.Marshal(definition)
	if err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	return wire, nil
}
