package oauthserverhttp

import (
	"encoding/json"
	"net/http"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/http/oauthserver/internal/transport"
	oauth "github.com/faustbrian/go-oauth-server"
)

const consentDeleteOperation = "identity.oauth-server.consent-delete"

type consentDeleteCompletion struct {
	Outcome   string             `json:"outcome"`
	CommandID identity.CommandID `json:"commandID"`
	Replayed  bool               `json:"replayed"`
}

func writeConsentDeleteResult(w http.ResponseWriter, r *http.Request, out oauth.ConsentDeleteResult, err error) {
	completion, ok := acknowledgeConsentMutation(w, r, out.Deleted, out.Completion, err)
	if !ok {
		return
	}
	transport.WriteJSON(w, http.StatusOK, struct {
		Deleted    bool                    `json:"deleted"`
		Completion consentDeleteCompletion `json:"completion"`
	}{Deleted: true, Completion: completion})
}

func writeConsentUpdateResult(w http.ResponseWriter, r *http.Request, out oauth.ConsentUpdateResult, err error) {
	completion, ok := acknowledgeConsentMutation(w, r, out.Updated, out.Completion, err)
	if !ok {
		return
	}
	transport.WriteJSON(w, http.StatusOK, struct {
		Updated    bool                    `json:"updated"`
		Completion consentDeleteCompletion `json:"completion"`
	}{Updated: true, Completion: completion})
}

func acknowledgeConsentMutation(w http.ResponseWriter, r *http.Request, applied bool, observation oauth.Completion, err error) (consentDeleteCompletion, bool) {
	// Do not contradict the native owner's completion or infer that an
	// ambiguous delivery left the approval active. The original request can
	// be repeated through the authenticated native operation.
	outcome := observation.Outcome
	if r.Context().Err() != nil || outcome == identity.CommitOutcomeUnknown || outcome == identity.CommitOutcomeCommitted && err != nil {
		consentReadReject(w, r, transport.Failure{Status: 503, Code: "unknown_completion"})
		return consentDeleteCompletion{}, false
	}
	if !applied && (outcome == identity.CommitOutcomeConflict || outcome == identity.CommitOutcomeInProgress) {
		code := "conflict"
		if outcome == identity.CommitOutcomeInProgress {
			code = "in_progress"
		}
		consentReadReject(w, r, transport.Failure{Status: 409, Code: code})
		return consentDeleteCompletion{}, false
	}
	if err != nil && !applied {
		consentReadReject(w, r, err)
		return consentDeleteCompletion{}, false
	}
	id, idErr := identity.ParseCommandID(string(observation.CommandID))
	if err != nil || !applied || outcome != identity.CommitOutcomeCommitted || idErr != nil {
		consentReadReject(w, r, transport.Failure{Status: 503, Code: "unknown_completion"})
		return consentDeleteCompletion{}, false
	}
	return consentDeleteCompletion{Outcome: "committed", CommandID: id, Replayed: observation.Replayed}, true
}

func consentMutationWire(cookie string, update bool) *identityhttp.WireOperation {
	object := func(required []string, fields map[string]any) map[string]any {
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": fields}
	}
	tokenID := map[string]any{"type": "string", "pattern": `^[A-Za-z0-9_-]{22}$`}
	inputFields := map[string]any{
		"consentID": tokenID, "version": map[string]any{"type": "integer", "minimum": 1},
	}
	required := []string{"consentID", "version"}
	parameters := []any{
		map[string]any{"name": "Origin", "in": "header", "required": true, "schema": map[string]any{"type": "string", "format": "uri"}},
		map[string]any{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string", "pattern": `^[A-Za-z0-9_-]{43}$`}},
	}
	operation, applied, schemeName := consentDeleteOperation, "deleted", "OAuthConsentDeleteSession"
	description := "Withdraw this exact version of the original session subject's approval. Requires the exact HTTPS issuer Origin and original synchronizer. No Idempotency-Key, bearer, or grant enumeration."
	completed := "Committed withdrawal, including an authenticated original replay."
	denied := "Redacted denial, not an acknowledged withdrawal."
	if update {
		operation, applied, schemeName = consentUpdateOperation, "updated", "OAuthConsentUpdateSession"
		description = "Narrow the exact approval to a strict subset of its scopes. Requires the exact HTTPS issuer Origin, original session synchronizer and original Idempotency-Key. The client, resource, and versions are preconditions."
		completed, denied = "Committed scope narrowing, including an authenticated original replay.", "Redacted denial, not acknowledged narrowing."
		required = append(required, "clientID", "clientVersion", "resource", "scopes")
		inputFields["clientID"] = map[string]any{"type": "string", "minLength": 1, "maxLength": 128}
		inputFields["clientVersion"] = map[string]any{"type": "integer", "minimum": 1}
		inputFields["resource"] = map[string]any{"type": "string", "format": "uri"}
		inputFields["scopes"] = map[string]any{"type": "array", "minItems": 1, "maxItems": 16, "uniqueItems": true,
			"items": map[string]any{"type": "string", "minLength": 1, "maxLength": 128}}
		parameters = append(parameters, map[string]any{"name": "Idempotency-Key", "in": "header", "required": true,
			"schema": map[string]any{"type": "string", "minLength": 1, "maxLength": 256}})
	}
	input := object(required, inputFields)
	success := object([]string{applied, "completion"}, map[string]any{
		applied: map[string]any{"type": "boolean", "const": true},
		"completion": object([]string{"outcome", "commandID", "replayed"}, map[string]any{
			"outcome": map[string]any{"type": "string", "const": "committed"}, "commandID": tokenID, "replayed": map[string]any{"type": "boolean"},
		}),
	})
	response := func(description string, schema any) map[string]any {
		return map[string]any{"description": description, "content": map[string]any{"application/json": map[string]any{"schema": schema}}}
	}
	responses := map[string]any{"200": response(completed, success)}
	for status, codes := range map[string][]string{
		"400": {"invalid_request"}, "403": {"authorization_denied", "https_required"}, "404": {"not_found"}, "405": {"method_not_allowed"},
		"409": {"conflict", "in_progress"}, "421": {"misdirected_request"}, "429": {"temporarily_unavailable"},
		"503": {"temporarily_unavailable", "unavailable", "unknown_completion"},
	} {
		responses[status] = response(denied, object([]string{"error"}, map[string]any{"error": map[string]any{"type": "string", "enum": codes}}))
	}
	responses["403"].(map[string]any)["content"].(map[string]any)["text/plain"] = map[string]any{"schema": map[string]any{"type": "string", "const": "identity.http.origin_denied\n"}}
	responses["405"].(map[string]any)["headers"] = map[string]any{"Allow": map[string]any{"schema": map[string]any{"const": http.MethodPost}}}
	responses["429"].(map[string]any)["headers"] = map[string]any{"Retry-After": map[string]any{"schema": map[string]any{"type": "string", "pattern": `^[0-9]+$`}}}
	definition, _ := json.Marshal(map[string]any{
		"operationId": operation, "responses": responses,
		"description": description,
		"security":    []any{map[string]any{schemeName: []string{}}},
		"parameters":  parameters,
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": input}}},
	})
	scheme, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": cookie})
	return &identityhttp.WireOperation{Definition: definition, SecuritySchemes: []identityhttp.WireComponent{{Name: schemeName, Definition: scheme}}}
}
