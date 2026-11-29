package scimhttp

import (
	"math"

	identityhttp "github.com/faustbrian/go-identity/http"
	organization "github.com/faustbrian/go-organization"
	scim "github.com/faustbrian/go-scim"
)

const (
	managedConnectionDeleteOperation = "identity.scim.connection-delete"

	managedDeletePending = "deletion-pending"
	managedDeleteUnknown = "outcome-unknown"
	managedDeleteLimited = "completed-local-with-external-limitation"
	managedDeleteDone    = "deleted"
	managedDeleteDisable = "write-disablement-pending"
	managedDeleteNoErase = "delete-unsupported"
)

type managedDeleteResponse struct {
	Deletion managedDeleteDisposition `json:"deletion"`
}

type managedDeleteDisposition struct {
	LocalAuthorityDenied bool                 `json:"localAuthorityDenied"`
	Cascade              managedDeleteCascade `json:"cascade"`
}

type managedDeleteCascade struct {
	CascadeID           organization.CascadeID    `json:"cascadeID"`
	Generation          uint64                    `json:"generation"`
	Status              string                    `json:"status"`
	ExternalLimitations []managedDeleteLimitation `json:"externalLimitations"`
}

type managedDeleteLimitation struct {
	ConsumerID string `json:"consumerID"`
	Code       string `json:"code"`
}

func projectManagedConnectionDelete(result scim.ConnectionDeleteResult) (managedDeleteResponse, error) {
	if result.Validate() != nil {
		return managedDeleteResponse{}, identityhttp.ErrUnavailable
	}
	cascade := result.Deletion.Cascade
	out := managedDeleteCascade{CascadeID: cascade.CascadeID, Generation: cascade.Generation, ExternalLimitations: make([]managedDeleteLimitation, 0, len(cascade.ExternalLimitations))}
	switch cascade.Status {
	case organization.CascadeDeletionPending:
		out.Status = managedDeletePending
	case organization.CascadeUnknown:
		out.Status = managedDeleteUnknown
	case organization.CascadeCompletedLocalWithExternalLimitation:
		out.Status = managedDeleteLimited
	case organization.CascadeDeleted:
		out.Status = managedDeleteDone
	default:
		return managedDeleteResponse{}, identityhttp.ErrUnavailable
	}
	for _, item := range cascade.ExternalLimitations {
		limit := managedDeleteLimitation{ConsumerID: item.ConsumerID}
		switch item.Code {
		case organization.CascadeExternalWriteDisablementPending:
			limit.Code = managedDeleteDisable
		case organization.CascadeExternalDeleteUnsupported:
			limit.Code = managedDeleteNoErase
		case organization.CascadeExternalOutcomeUnknown:
			limit.Code = managedDeleteUnknown
		default:
			return managedDeleteResponse{}, identityhttp.ErrUnavailable
		}
		out.ExternalLimitations = append(out.ExternalLimitations, limit)
	}
	return managedDeleteResponse{Deletion: managedDeleteDisposition{LocalAuthorityDenied: true, Cascade: out}}, nil
}

func managedConnectionDeleteWire(cookie string) *identityhttp.WireOperation {
	id := managedConnectionIDWire()
	positive := fields{"type": "integer", "minimum": 1, "maximum": uint64(math.MaxUint64)}
	request := wireObject([]string{"connectionID", "expectedVersion"}, fields{
		"connectionID": id, "expectedVersion": fields{"type": "integer", "minimum": 1, "maximum": uint64(math.MaxUint64 - 1)},
	})
	limitation := wireObject([]string{"consumerID", "code"}, fields{
		"consumerID": fields{"enum": []string{"scim", "scim/organization", "sso", "audit"}},
		"code":       fields{"enum": []string{managedDeleteDisable, managedDeleteNoErase, managedDeleteUnknown}},
	})
	limits := fields{"type": "array", "maxItems": 128, "uniqueItems": true, "items": limitation}
	cascade := wireObject([]string{"cascadeID", "generation", "status", "externalLimitations"}, fields{
		"cascadeID": id, "generation": positive,
		"status":              fields{"enum": []string{managedDeletePending, managedDeleteUnknown, managedDeleteLimited, managedDeleteDone}},
		"externalLimitations": limits,
	})
	cascade["allOf"] = []fields{
		{"if": fields{"properties": fields{"status": fields{"const": managedDeleteDone}}}, "then": fields{"properties": fields{"externalLimitations": fields{"maxItems": 0}}}},
		{"if": fields{"properties": fields{"status": fields{"const": managedDeleteLimited}}}, "then": fields{"properties": fields{
			"externalLimitations": fields{"minItems": 1, "items": fields{"properties": fields{"code": fields{"const": managedDeleteNoErase}}}},
		}}},
	}
	success := wireObject([]string{"deletion"}, fields{"deletion": wireObject([]string{"localAuthorityDenied", "cascade"}, fields{
		"localAuthorityDenied": fields{"const": true}, "cascade": cascade,
	})})
	responses := fields{}
	response := func(description string, schema fields) fields {
		return fields{"description": description, "content": fields{"application/json": fields{"schema": schema}}}
	}
	plain := func(code string) fields { return wireObject([]string{"error"}, fields{"error": fields{"const": code}}) }
	commandError := func(code string) fields {
		return wireObject([]string{"error", "commandID"}, fields{"error": fields{"const": code}, "commandID": id})
	}
	for status, code := range map[string]string{"400": "invalid_request", "401": "unauthenticated", "403": "forbidden", "404": "not_found", "405": "method_not_allowed", "429": "rate_limited"} {
		responses[status] = response("The delete operation did not return a result.", plain(code))
	}
	responses["200"] = response("The original admitted deletion and current known cleanup disposition; local authority stays denied.", success)
	responses["409"] = response("The expected version or original intent conflicts, or the same command is still in progress.", fields{"oneOf": []fields{plain("conflict"), commandError("conflict"), commandError("in_progress")}})
	responses["503"] = response("Required authority is unavailable or commit is unconfirmed. Repeat the exact selector to recover the original.", fields{"oneOf": []fields{plain("unavailable"), commandError("outcome_unknown")}})
	for _, status := range []string{"409", "429"} {
		responses[status].(fields)["headers"] = fields{"Retry-After": fields{"schema": fields{"type": "string", "pattern": "^[0-9]+$"}, "description": "Bounded retry guidance when available."}}
	}
	return &identityhttp.WireOperation{
		SecuritySchemes: []identityhttp.WireComponent{{Name: "SCIMManagedConnectionDeleteCookie", Definition: wireJSON(fields{
			"type": "apiKey", "in": "cookie", "name": cookie, "description": "The original ordinary administrator session cookie.",
		})}},
		Definition: wireJSON(fields{
			"operationId": managedConnectionDeleteOperation,
			"security":    []fields{{"SCIMManagedConnectionDeleteCookie": []string{}}},
			"description": "Requires the exact HTTPS tenant Origin, stored session synchronizer and native fresh org:scim-write. No Idempotency-Key is accepted. Repeat the original connection and expected version using the original session. Local denial is not deletion cleanup or removal of users and memberships.",
			"responses":   responses,
			"parameters": []fields{
				{"name": "Origin", "in": "header", "required": true, "schema": fields{"type": "string"}},
				{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": fields{"type": "string", "minLength": 43, "maxLength": 43, "writeOnly": true}},
			},
			"requestBody": fields{"required": true, "content": fields{"application/json": fields{"schema": request}}},
		}),
	}
}
