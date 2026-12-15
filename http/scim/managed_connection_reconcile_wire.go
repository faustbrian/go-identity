package scimhttp

import (
	"math"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	organization "github.com/faustbrian/go-organization"
	scim "github.com/faustbrian/go-scim"
)

type managedConnectionReconcileResponse struct {
	Result managedConnectionReconcileView `json:"result"`
}

type managedConnectionReconcileView struct {
	TenantID             identity.TenantID                `json:"tenantID"`
	OrganizationID       organization.ID                  `json:"organizationID"`
	ProviderID           scim.ProviderID                  `json:"providerID"`
	ConnectionID         scim.ConnectionID                `json:"connectionID"`
	ConnectionVersion    uint64                           `json:"connectionVersion"`
	Mode                 string                           `json:"mode"`
	Examined             uint32                           `json:"examined"`
	Counts               managedConnectionReconcileCounts `json:"counts"`
	NextCursor           string                           `json:"nextCursor,omitempty"`
	ReconciliationCursor string                           `json:"reconciliationCursor,omitempty"`
}

type managedConnectionReconcileCounts struct {
	Create   uint32 `json:"create"`
	Update   uint32 `json:"update"`
	Suspend  uint32 `json:"suspend"`
	Remove   uint32 `json:"remove"`
	Conflict uint32 `json:"conflict"`
}

func projectManagedConnectionReconcile(in managedConnectionReconcileInput, result scim.ConnectionReconcileResult, limits scim.Limits) (managedConnectionReconcileResponse, error) {
	if result.Validate(in.selector, limits) != nil || result.Scope.TenantID != in.facts.TenantID() ||
		result.Mode != scim.ConnectionReconcileDryRun || len(result.NextCursor) > managedConnectionReconcileMaximumCursor ||
		len(result.ReconciliationCursor) > managedConnectionReconcileMaximumCursor {
		return managedConnectionReconcileResponse{}, identityhttp.ErrUnavailable
	}
	return managedConnectionReconcileResponse{Result: managedConnectionReconcileView{
		TenantID: result.Scope.TenantID, OrganizationID: result.Scope.OrganizationID,
		ProviderID: result.Scope.ProviderID, ConnectionID: result.Scope.ProviderConnectionID,
		ConnectionVersion: result.ConnectionVersion, Mode: "dry-run", Examined: result.Examined,
		Counts: managedConnectionReconcileCounts{Create: result.Counts.Create, Update: result.Counts.Update,
			Suspend: result.Counts.Suspend, Remove: result.Counts.Remove, Conflict: result.Counts.Conflict},
		NextCursor: result.NextCursor, ReconciliationCursor: result.ReconciliationCursor,
	}}, nil
}

func managedConnectionReconcileWire(cookie string, limits scim.Limits) *identityhttp.WireOperation {
	id := managedConnectionIDWire()
	version := fields{"type": "integer", "minimum": 1, "maximum": uint64(math.MaxUint64)}
	maximumItems := min(managedConnectionReconcileMaximumItems, limits.PageMax, limits.SnapshotResources)
	cursor := fields{"type": "string", "maxLength": min(managedConnectionReconcileMaximumCursor, limits.StringBytes), "description": "Native opaque continuation, bounded in bytes; never authority or a resource ID."}
	mode := fields{"const": "dry-run"}
	request := wireObject([]string{"connectionID", "expectedVersion", "mode", "limit"}, fields{
		"connectionID": id, "expectedVersion": version, "mode": mode, "cursor": cursor,
		"limit": fields{"type": "integer", "minimum": 1, "maximum": maximumItems},
	})
	count := fields{"type": "integer", "minimum": 0, "maximum": maximumItems}
	counts := wireObject([]string{"create", "update", "suspend", "remove", "conflict"}, fields{
		"create": count, "update": count, "suspend": count, "remove": count, "conflict": count,
	})
	continuation := fields{"type": "string", "minLength": 1, "maxLength": min(managedConnectionReconcileMaximumCursor, limits.StringBytes)}
	result := wireObject([]string{"tenantID", "organizationID", "providerID", "connectionID", "connectionVersion", "mode", "examined", "counts"}, fields{
		"tenantID": id, "organizationID": id, "connectionID": id,
		"providerID":        fields{"type": "string", "minLength": 1, "maxLength": 128, "pattern": `^[!-~]+$`, "not": fields{"pattern": `[/\\?#]`}},
		"connectionVersion": version, "mode": mode, "examined": count, "counts": counts,
		"nextCursor": continuation, "reconciliationCursor": continuation,
	})
	result["not"] = fields{"required": []string{"nextCursor", "reconciliationCursor"}}
	errorSchema := wireObject([]string{"error"}, fields{"error": fields{"type": "string", "enum": []string{
		"invalid_request", "unauthenticated", "forbidden", "not_found", "method_not_allowed", "conflict", "rate_limited", "unavailable",
	}}})
	responses := fields{}
	for _, status := range []string{"400", "401", "403", "404", "405", "409", "429", "503"} {
		responses[status] = fields{"description": "No reconciliation result or continuation is confirmed. Retry uncertainty with the original selector and key unchanged.", "content": fields{"application/json": fields{"schema": errorSchema}}}
	}
	responses["200"] = fields{"description": "Native attributed dry-run observation, not applied repairs or refreshed authority. Counts classify proposed actions. nextCursor selects a new page; reconciliationCursor identifies an unresolved original outcome and must never be used as nextCursor.",
		"content": fields{"application/json": fields{"schema": wireObject([]string{"result"}, fields{"result": result})}}}
	responses["429"].(fields)["headers"] = fields{"Retry-After": fields{"schema": fields{"type": "string", "pattern": "^[0-9]+$"}, "description": "Bounded ceiling seconds for a known audited limit."}}
	return &identityhttp.WireOperation{
		SecuritySchemes: []identityhttp.WireComponent{{Name: "SCIMManagedConnectionReconcileCookie", Definition: wireJSON(fields{
			"type": "apiKey", "in": "cookie", "name": cookie, "description": "The original ordinary administrator session cookie.",
		})}},
		Definition: wireJSON(fields{
			"operationId": managedConnectionReconcileOperation,
			"security":    []fields{{"SCIMManagedConnectionReconcileCookie": []string{}}},
			"description": "Selected dry-run mode only; apply is rejected before native invocation. Requires exact HTTPS tenant Origin, stored session synchronizer and native fresh org:scim-reconcile authority. Exactly one original Idempotency-Key binds native admission and recovery; repeat it and the exact original selector after uncertainty. Native cursors are not permissions, and a dry-run cannot authorize apply. All responses are no-store; no session, synchronizer, request key, command authority or bearer is returned.",
			"responses":   responses,
			"parameters": []fields{
				{"name": "Origin", "in": "header", "required": true, "schema": fields{"type": "string"}},
				{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": fields{"type": "string", "minLength": 43, "maxLength": 43, "writeOnly": true}},
				{"name": "Idempotency-Key", "in": "header", "required": true, "schema": fields{"type": "string", "minLength": 1, "maxLength": 256, "writeOnly": true}},
			},
			"requestBody": fields{"required": true, "content": fields{"application/json": fields{"schema": request}}},
		}),
	}
}
