package sessionhttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
)

// AdminUserUpdateInput holds original ordinary session custody and canonical
// keyed field intent for one administrative update. It must not be logged,
// persisted or retained beyond the bounded native call.
type AdminUserUpdateInput struct {
	TenantID        identity.TenantID
	Bearer          authentication.BearerCredential
	CSRF            session.CSRFToken
	Key             identity.IdempotencyKey
	UserID          identity.UserID
	ExpectedVersion uint64
	Fields          []identity.AttributeUpdate
}

// Format suppresses original credentials and field values.
func (AdminUserUpdateInput) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "sessionhttp.AdminUserUpdateInput(redacted)")
}

// MarshalJSON rejects implicit serialization of original credential custody.
func (AdminUserUpdateInput) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }

// AdminUserUpdateService owns original-session authentication, exact action
// and per-field authorization and keyed native update intent, with the same
// admission contract as AdminUserStatusService. A stale expected version is a
// ConflictError; a field the administrator may not write is ForbiddenError.
type AdminUserUpdateService interface {
	UpdateUserWithAdmission(context.Context, AdminUserUpdateInput, func(context.Context, identity.UserID) error) (identity.UserUpdateAdminResult, error)
}

type adminUpdateHandler struct {
	adminStatusHandler
	update AdminUserUpdateService
}

type adminUpdateResponse struct {
	CommandID     identity.CommandID `json:"commandID,omitempty"`
	CommitOutcome string             `json:"commitOutcome"`
	User          *adminStatusUser   `json:"user,omitempty"`
	Error         string             `json:"error,omitempty"`
}

// committedAdminResult reports a well-formed committed admin command result.
func committedAdminResult(id identity.CommandID, outcome identity.CommitOutcome) bool {
	_, err := identity.ParseCommandID(string(id))
	return err == nil && outcome == identity.CommitOutcomeCommitted
}

func writeAdminUpdate(w http.ResponseWriter, status int, out adminUpdateResponse) {
	body, err := json.Marshal(out)
	if err != nil {
		status, body = 503, []byte(`{"commitOutcome":"none","error":"unavailable"}`)
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func (h adminUpdateHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r == nil || r.URL == nil {
		writeAdminUpdate(w, 400, adminUpdateResponse{CommitOutcome: "none", Error: "invalid_request"})
		return
	}
	if r.URL.Path != h.path || r.URL.EscapedPath() != h.path {
		writeAdminUpdate(w, 404, adminUpdateResponse{CommitOutcome: "none", Error: "not_found"})
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeAdminUpdate(w, 405, adminUpdateResponse{CommitOutcome: "none", Error: "method_not_allowed"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), h.duration)
	defer cancel()
	input, facts, err := h.decodeUpdate(r.WithContext(ctx))
	if err != nil {
		status, code := adminStatusError(err)
		writeAdminUpdate(w, status, adminUpdateResponse{CommitOutcome: "none", Error: code})
		return
	}
	attempted := false
	var retry time.Duration
	var admissionErr error
	admit := func(bounded context.Context, actor identity.UserID) error {
		if attempted || bounded == nil || bounded.Err() != nil || ctx.Err() != nil || !adminStatusID(string(actor)) {
			attempted, admissionErr = true, identity.UnavailableError{}
			return admissionErr
		}
		attempted = true
		retry, admissionErr = h.rate.AdmitUserStatus(bounded, facts, h.operation, actor)
		if errors.Is(admissionErr, identityhttp.ErrRateLimited) && retry >= time.Second && retry <= time.Minute && retry%time.Second == 0 {
			return admissionErr
		}
		if admissionErr != nil || retry != 0 {
			admissionErr = identity.UnavailableError{}
		}
		return admissionErr
	}
	result, err := h.update.UpdateUserWithAdmission(ctx, input, admit)
	if attempted && admissionErr == nil && committedAdminResult(result.CommandID, result.CommitOutcome) {
		// A committed outcome is definite: neither the caller's deadline nor a
		// withheld projection may report it as failed.
		out := adminUpdateResponse{CommandID: result.CommandID, CommitOutcome: logoutOutcome(identity.CommitOutcomeCommitted)}
		// The user is shown only when its projection came back intact and
		// valid; otherwise it is omitted and the commit still stands.
		if err == nil && result.User.ID != "" && result.User.Validate(input.TenantID) == nil && result.User.ID == input.UserID && result.User.Version == input.ExpectedVersion+1 {
			out.User = &adminStatusUser{ID: result.User.ID, TenantID: result.User.TenantID, Status: result.User.Status, Version: result.User.Version}
		}
		writeAdminUpdate(w, 200, out)
		return
	}
	if !attempted || admissionErr != nil || ctx.Err() != nil {
		status, code := 503, "unavailable"
		if !attempted && err != nil && ctx.Err() == nil {
			status, code = adminStatusError(err)
		}
		if attempted && ctx.Err() == nil && errors.Is(admissionErr, identityhttp.ErrRateLimited) {
			status, code = 429, "rate_limited"
			w.Header().Set("Retry-After", strconv.FormatInt(int64(retry/time.Second), 10))
		}
		writeAdminUpdate(w, status, adminUpdateResponse{CommitOutcome: "none", Error: code})
		return
	}
	out := adminUpdateResponse{CommitOutcome: "none"}
	if _, e := identity.ParseCommandID(string(result.CommandID)); e == nil && result.CommitOutcome >= identity.CommitOutcomeNotCommitted && result.CommitOutcome <= identity.CommitOutcomeInProgress {
		out.CommandID, out.CommitOutcome = result.CommandID, logoutOutcome(result.CommitOutcome)
	}
	switch {
	case err != nil:
		status, code := adminStatusError(err)
		out.Error = code
		writeAdminUpdate(w, status, out)
	case result.CommitOutcome != identity.CommitOutcomeCommitted:
		out.Error = "conflict"
		writeAdminUpdate(w, 409, out)
	case out.CommandID == "" || result.User.Validate(input.TenantID) != nil || result.User.ID != input.UserID || result.User.Version != input.ExpectedVersion+1:
		// A committed claim the transport cannot back may still have
		// committed, so the outcome is unknown, never none. The owner's
		// command is not echoed: nothing ties it to this request.
		writeAdminUpdate(w, 503, adminUpdateResponse{CommitOutcome: logoutOutcome(identity.CommitOutcomeUnknown), Error: "unavailable"})
	default:
		out.User = &adminStatusUser{ID: result.User.ID, TenantID: result.User.TenantID, Status: result.User.Status, Version: result.User.Version}
		writeAdminUpdate(w, 200, out)
	}
}

// decodeUpdate admits exactly userID, expectedVersion and 1..64 typed fields.
func (h adminUpdateHandler) decodeUpdate(r *http.Request) (AdminUserUpdateInput, identityhttp.NetworkFacts, error) {
	var empty identityhttp.NetworkFacts
	if r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Trailer) != 0 {
		return AdminUserUpdateInput{}, empty, identityhttp.DecodeError{}
	}
	key, _, err := h.decoder.IdempotencyKey(r, identityhttp.HeaderRequired)
	if err != nil {
		return AdminUserUpdateInput{}, empty, err
	}
	facts, err := h.network.Resolve(r)
	if err != nil {
		return AdminUserUpdateInput{}, empty, adminStatusMisdirected{}
	}
	if facts.Realm() != identityhttp.RealmTenant || facts.Scheme() != "https" || facts.TenantID() == "" {
		return AdminUserUpdateInput{}, empty, adminStatusMisdirected{}
	}
	if _, err := h.origin.CheckBound(r, identityhttp.Origin(facts.Origin())); err != nil {
		return AdminUserUpdateInput{}, empty, err
	}
	bearer, _, err := h.decoder.CookieBearer(r, h.cookie, identityhttp.HeaderRequired)
	if err != nil {
		return AdminUserUpdateInput{}, empty, err
	}
	fields, err := identityhttp.DecodeJSON[map[string]json.RawMessage](h.decoder, r)
	if err != nil {
		return AdminUserUpdateInput{}, empty, err
	}
	var id string
	input := AdminUserUpdateInput{TenantID: facts.TenantID(), Bearer: bearer, Key: key}
	if len(fields) != 3 || !adminStatusValue(fields["userID"], &id) || !adminStatusID(id) || !adminStatusValue(fields["expectedVersion"], &input.ExpectedVersion) || input.ExpectedVersion == 0 || input.ExpectedVersion == ^uint64(0) {
		return AdminUserUpdateInput{}, empty, identityhttp.DecodeError{}
	}
	input.UserID = identity.UserID(id)
	var values []map[string]json.RawMessage
	if raw := fields["fields"]; string(raw) == "null" || json.Unmarshal(raw, &values) != nil || len(values) == 0 || len(values) > 64 {
		return AdminUserUpdateInput{}, empty, identityhttp.DecodeError{}
	}
	for _, value := range values {
		update, err := decodeProfileUpdateField(value)
		if err != nil {
			return AdminUserUpdateInput{}, empty, err
		}
		input.Fields = append(input.Fields, update)
	}
	input.CSRF, _, err = identityhttp.DecodeCSRF(h.csrf, r, session.ParseCSRFToken)
	if err != nil {
		return AdminUserUpdateInput{}, empty, err
	}
	return input, facts, nil
}

func adminUserUpdateWire(cookie string) *identityhttp.WireOperation {
	object := func(required []string, properties map[string]any) map[string]any {
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": properties}
	}
	text := func(maximum int) map[string]any {
		return map[string]any{"type": "string", "minLength": 1, "maxLength": maximum}
	}
	id := map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{21}[AQgw]$"}
	field := object([]string{"name", "kind", "value"}, map[string]any{
		"name": text(128), "kind": map[string]any{"type": "string", "enum": []string{"string", "bool", "int64", "time", "string-list"}},
		"value": map[string]any{"description": "Whole replacement value: a string, boolean, decimal int64 string, RFC 3339 UTC time or string array, matching kind.", "writeOnly": true},
	})
	request := object([]string{"userID", "expectedVersion", "fields"}, map[string]any{
		"userID": text(128), "expectedVersion": map[string]any{"type": "integer", "minimum": 1, "maximum": uint64(18446744073709551614)},
		"fields": map[string]any{"type": "array", "minItems": 1, "maxItems": 64, "items": field},
	})
	user := object([]string{"id", "tenantID", "status", "version"}, map[string]any{
		"id": text(128), "tenantID": text(128), "status": map[string]any{"type": "string"}, "version": map[string]any{"type": "integer", "minimum": 2},
	})
	success := object([]string{"commandID", "commitOutcome", "user"}, map[string]any{"commandID": id, "commitOutcome": map[string]any{"const": "committed"}, "user": user})
	failure := object([]string{"commitOutcome", "error"}, map[string]any{
		"commandID": id, "commitOutcome": map[string]any{"type": "string", "enum": []string{"none", "not_committed", "committed", "unknown", "conflict", "in_progress"}},
		"error": map[string]any{"type": "string", "enum": []string{"invalid_request", "denied", "conflict", "unavailable", "rate_limited", "misdirected_request", "not_found", "method_not_allowed"}},
	})
	content := func(schema any) map[string]any {
		return map[string]any{"application/json": map[string]any{"schema": schema}}
	}
	responses := map[string]any{"200": map[string]any{"description": "Safe User after the versioned update. No field values, cookie or CSRF token are returned.", "content": content(success)}}
	for _, status := range []string{"400", "403", "404", "405", "409", "421", "429", "503"} {
		responses[status] = map[string]any{"description": "Redacted non-success. 409 is a stale version or reused key with another intent; 403 includes a field the administrator may not write.", "content": content(failure)}
	}
	responses["403"].(map[string]any)["content"].(map[string]any)["text/plain"] = map[string]any{"schema": map[string]any{"type": "string", "const": "identity.http.origin_denied\n"}}
	header := func(name string, schema any, description string) map[string]any {
		return map[string]any{"in": "header", "name": name, "required": true, "description": description, "schema": schema}
	}
	definition, _ := json.Marshal(map[string]any{
		"operationId": "identity.user.update-admin",
		"description": "Explicit opt-in administrative versioned field update on the mapped HTTPS tenant. Only the original administrator cookie and its stored synchronizer confer custody. Native authentication and per-field authorization derive the actor before the shared administrative quota and request-key resolution. Exact retry returns the original receipt; a changed body under the same key conflicts. Responses are no-store and nosniff.",
		"security":    []any{map[string]any{"AdminUserUpdateCookie": []string{}}},
		"parameters": []any{
			header("Origin", text(2048), "Exactly one explicit trusted HTTPS Origin; no Referer fallback."),
			header("X-CSRF-Token", map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{43}$"}, "Original stored-session synchronizer token."),
			header("Idempotency-Key", map[string]any{"type": "string", "pattern": "^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,256}$"}, "Exactly one opaque case-sensitive key."),
		},
		"requestBody": map[string]any{"required": true, "content": content(request)}, "responses": responses,
	})
	scheme, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": cookie, "description": "Required original administrator session cookie."})
	return &identityhttp.WireOperation{Definition: definition, SecuritySchemes: []identityhttp.WireComponent{{Name: "AdminUserUpdateCookie", Definition: scheme}}}
}
