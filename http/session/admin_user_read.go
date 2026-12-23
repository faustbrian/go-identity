package sessionhttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	authentication "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
)

const (
	adminUserGetOperation  = "identity.user.get"
	adminUserGetPath       = "/v1/user/get"
	adminUserListOperation = "identity.user.list"
	adminUserListPath      = "/v1/user/list"
	adminUserReadBytes     = 64 << 10
)

// AdminUserGetInput borrows original ordinary-session custody for one exact
// user in the trusted mapped tenant. It grants no authority and must not be
// retained.
type AdminUserGetInput struct {
	TenantID identity.TenantID
	Bearer   authentication.BearerCredential
	UserID   identity.UserID
}

// Format prevents accidental credential and target disclosure.
func (AdminUserGetInput) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "sessionhttp.AdminUserGetInput(redacted)")
}

// MarshalJSON denies implicit credential serialization.
func (AdminUserGetInput) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }

// AdminUserListInput borrows original ordinary-session custody for one bounded
// page of the trusted mapped tenant's directory.
type AdminUserListInput struct {
	TenantID identity.TenantID
	Bearer   authentication.BearerCredential
	Filters  identity.UserListFilters
	Cursor   string
	Limit    uint32
}

// Format prevents accidental credential, filter and cursor disclosure.
func (AdminUserListInput) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "sessionhttp.AdminUserListInput(redacted)")
}

// MarshalJSON denies implicit credential serialization.
func (AdminUserListInput) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }

// AdminUserReadService owns fresh original-session authentication and exact
// target or collection authorization. It calls admission synchronously once
// after authentication and before any directory read, honors admission
// errors and never retains the callback. An unknown user, a user outside the
// mapped tenant and a target the policy refuses must all return
// identity.ErrUserAbsent so the response cannot enumerate users.
type AdminUserReadService interface {
	GetUserWithAdmission(context.Context, AdminUserGetInput, func(context.Context, identity.UserID) error) (identity.UserGetResult, error)
	ListUsersWithAdmission(context.Context, AdminUserListInput, func(context.Context, identity.UserID) error) (identity.UserListResult, error)
}

// AdminUserReadConfig selects GET /v1/user/get, GET /v1/user/list or both
// over the shared rate.admin quota. Network is copied; borrowed Native and
// Rate must outlive requests and support concurrent calls. MaximumDuration is
// 1ms..30s and never extends an earlier inbound deadline.
type AdminUserReadConfig struct {
	Network            identityhttp.NetworkConfig
	OriginalCookieName string
	Native             AdminUserReadService
	Rate               AdminUserStatusRate
	MaximumDuration    time.Duration
	Get, List          bool
}

// NewAdminUserReadFeature constructs only the selected canonical identity
// GET operations without IO. The mapped HTTPS tenant and the original
// ordinary cookie are the sole authority channel; bodies, CSRF inputs and
// idempotency keys deny before native work, and a browser Sec-Fetch-Site
// other than same-origin or none is refused before the quota. Responses are
// no-store.
func NewAdminUserReadFeature(c AdminUserReadConfig) (identityhttp.Feature, error) {
	name := c.OriginalCookieName
	if !c.Get && !c.List || adminStatusMissing(c.Native) || adminStatusMissing(c.Rate) || !c.Rate.Configured() ||
		c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second ||
		len(name) <= len("__Host-") || len(name) > 128 || !strings.HasPrefix(name, "__Host-") ||
		name == accountSetBrowserCookieName || strings.HasPrefix(name, "__Host-identity-account-slot-") ||
		name == "__Host-identity_impersonation" || name == "__Host-identity_impersonation_csrf" ||
		(&http.Cookie{Name: name, Value: "x", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode}).Valid() != nil {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	network, err := identityhttp.NewNetworkResolver(c.Network)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	decoder, err := identityhttp.NewRequestDecoder(c.Network.Limits)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	operations := make([]identityhttp.OperationDescriptor, 0, 2)
	for _, selected := range []struct {
		enabled         bool
		operation, path string
	}{{c.Get, adminUserGetOperation, adminUserGetPath}, {c.List, adminUserListOperation, adminUserListPath}} {
		if !selected.enabled {
			continue
		}
		h := adminUserReadHandler{network: network, decoder: decoder, cookie: name, native: c.Native, rate: c.Rate, duration: c.MaximumDuration, operation: selected.operation, path: selected.path}
		op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
			Owner: "identity", OperationID: selected.operation, Handler: h,
			CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFNone}, MaximumSerializedBytes: adminUserReadBytes,
		})
		if err != nil {
			return identityhttp.Feature{}, err
		}
		op.Wire = adminUserReadWire(selected.operation, name)
		operations = append(operations, op)
	}
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity", Operations: operations})
}

type adminUserReadHandler struct {
	network         *identityhttp.NetworkResolver
	decoder         *identityhttp.RequestDecoder
	cookie          string
	native          AdminUserReadService
	rate            AdminUserStatusRate
	duration        time.Duration
	operation, path string
}

type adminUserReadPage struct {
	Users      []adminStatusUser `json:"users"`
	NextCursor string            `json:"nextCursor,omitempty"`
}

func writeAdminUserReadError(w http.ResponseWriter, status int, code string) {
	body, _ := json.Marshal(struct {
		Error string `json:"error"`
	}{Error: code})
	response(w, status, string(body))
}

func (h adminUserReadHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r == nil || r.URL == nil {
		writeAdminUserReadError(w, 400, "invalid_request")
		return
	}
	if r.URL.Path != h.path || r.URL.EscapedPath() != h.path {
		writeAdminUserReadError(w, 404, "not_found")
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeAdminUserReadError(w, 405, "method_not_allowed")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), h.duration)
	defer cancel()
	get, list, tenant, facts, err := h.decode(r.WithContext(ctx))
	if err != nil {
		status, code := adminStatusError(err)
		writeAdminUserReadError(w, status, code)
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
	var body []byte
	if h.operation == adminUserGetOperation {
		var result identity.UserGetResult
		result, err = h.native.GetUserWithAdmission(ctx, get, admit)
		if err == nil && attempted && admissionErr == nil {
			u := result.User
			if u.ID != get.UserID || u.Validate(tenant) != nil {
				err = identity.UnavailableError{}
			} else {
				body, err = json.Marshal(struct {
					User adminStatusUser `json:"user"`
				}{adminStatusUser{ID: u.ID, TenantID: u.TenantID, Status: u.Status, Version: u.Version}})
			}
		}
	} else {
		var result identity.UserListResult
		result, err = h.native.ListUsersWithAdmission(ctx, list, admit)
		if err == nil && attempted && admissionErr == nil {
			page := adminUserReadPage{Users: make([]adminStatusUser, 0, len(result.Users)), NextCursor: result.NextCursor}
			if len(result.Users) > int(list.Limit) || len(result.NextCursor) > 1024 {
				err = identity.UnavailableError{}
			}
			for _, u := range result.Users {
				if u.Validate(tenant) != nil {
					err = identity.UnavailableError{}
					break
				}
				page.Users = append(page.Users, adminStatusUser{ID: u.ID, TenantID: u.TenantID, Status: u.Status, Version: u.Version})
			}
			if err == nil {
				body, err = json.Marshal(page)
			}
		}
	}
	switch {
	case ctx.Err() != nil:
		writeAdminUserReadError(w, 503, "unavailable")
	case attempted && errors.Is(admissionErr, identityhttp.ErrRateLimited):
		w.Header().Set("Retry-After", strconv.FormatInt(int64(retry/time.Second), 10))
		writeAdminUserReadError(w, 429, "rate_limited")
	case attempted && admissionErr != nil:
		writeAdminUserReadError(w, 503, "unavailable")
	case errors.Is(err, identity.ErrUserAbsent):
		// Unknown, foreign-tenant and refused targets are indistinguishable.
		writeAdminUserReadError(w, 404, "not_found")
	case err != nil:
		status, code := adminStatusError(err)
		writeAdminUserReadError(w, status, code)
	case !attempted || len(body) > adminUserReadBytes:
		writeAdminUserReadError(w, 503, "unavailable")
	default:
		response(w, 200, string(body))
	}
}

// decode admits exactly userID for get, and status (1..16, comma-separated), limit
// (1..100), an optional cursor and an optional identifierKind+identifier pair
// for list, all in the query.
func (h adminUserReadHandler) decode(r *http.Request) (AdminUserGetInput, AdminUserListInput, identity.TenantID, identityhttp.NetworkFacts, error) {
	var get AdminUserGetInput
	var list AdminUserListInput
	var empty identityhttp.NetworkFacts
	// net/http owns the empty HTTP/2 stream framing (admin_session_list.go).
	if r.ContentLength != 0 || len(r.TransferEncoding) != 0 || len(r.Trailer) != 0 ||
		r.ProtoMajor != 2 && r.Body != nil && r.Body != http.NoBody {
		return get, list, "", empty, identityhttp.DecodeError{}
	}
	for name := range r.Header {
		switch auditRetentionPolicyChannel(name) {
		case "csrftoken", "xcsrftoken", "idempotencykey", "xidempotencykey":
			return get, list, "", empty, identityhttp.DecodeError{}
		}
	}
	// A browser marks cross-site and same-site subresource or navigation
	// requests; only same-origin and user-initiated (none) reads may spend
	// the administrator's quota. Non-browser clients send no such header.
	if site := r.Header.Values("Sec-Fetch-Site"); len(site) > 1 || len(site) == 1 && site[0] != "same-origin" && site[0] != "none" {
		return get, list, "", empty, identity.ForbiddenError{}
	}
	for _, cookie := range r.Cookies() {
		name := auditRetentionPolicyChannel(cookie.Name)
		if name == "csrftoken" || name == "xcsrftoken" || name == "idempotencykey" || name == "xidempotencykey" ||
			name == auditRetentionPolicyChannel(h.cookie) && cookie.Name != h.cookie {
			return get, list, "", empty, identityhttp.DecodeError{}
		}
	}
	query, err := h.decoder.Query(r)
	if err != nil {
		return get, list, "", empty, err
	}
	if h.operation == adminUserGetOperation {
		if len(query) != 1 || len(query["userID"]) != 1 || !adminStatusID(query.Get("userID")) {
			return get, list, "", empty, identityhttp.DecodeError{}
		}
		get.UserID = identity.UserID(query.Get("userID"))
	} else {
		for key, values := range query {
			switch key {
			case "status", "limit", "cursor", "identifierKind", "identifier":
				if len(values) != 1 {
					return get, list, "", empty, identityhttp.DecodeError{}
				}
			default:
				return get, list, "", empty, identityhttp.DecodeError{}
			}
		}
		limit, err := strconv.ParseUint(query.Get("limit"), 10, 32)
		statuses := strings.Split(query.Get("status"), ",")
		if err != nil || limit < 1 || limit > 100 || strconv.FormatUint(limit, 10) != query.Get("limit") || query.Get("status") == "" || len(statuses) > 16 {
			return get, list, "", empty, identityhttp.DecodeError{}
		}
		list.Limit = uint32(limit)
		for _, status := range statuses {
			list.Filters.Statuses = append(list.Filters.Statuses, identity.Status(status))
		}
		_, hasKind := query["identifierKind"]
		_, hasIdentifier := query["identifier"]
		if hasKind != hasIdentifier || query.Has("cursor") && (query.Get("cursor") == "" || len(query.Get("cursor")) > 1024) {
			return get, list, "", empty, identityhttp.DecodeError{}
		}
		list.Filters.IdentifierKind = identity.IdentifierKind(query.Get("identifierKind"))
		list.Filters.CanonicalIdentifier, list.Cursor = query.Get("identifier"), query.Get("cursor")
	}
	facts, err := h.network.Resolve(r)
	if err != nil {
		var malformed identityhttp.DecodeError
		if errors.As(err, &malformed) {
			err = adminStatusMisdirected{}
		}
		return get, list, "", empty, err
	}
	if facts.Realm() != identityhttp.RealmTenant || facts.Scheme() != "https" || facts.TenantID() == "" {
		return get, list, "", empty, adminStatusMisdirected{}
	}
	bearer, present, err := h.decoder.CookieBearer(r, h.cookie, identityhttp.HeaderOptional)
	if err != nil {
		return get, list, "", empty, err
	}
	if !present {
		return get, list, "", empty, identity.ForbiddenError{}
	}
	get.TenantID, get.Bearer = facts.TenantID(), bearer
	list.TenantID, list.Bearer = facts.TenantID(), bearer
	return get, list, facts.TenantID(), facts, nil
}

func adminUserReadWire(operation, cookie string) *identityhttp.WireOperation {
	object := func(required []string, properties map[string]any) map[string]any {
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": properties}
	}
	text := func(maximum int) map[string]any {
		return map[string]any{"type": "string", "minLength": 1, "maxLength": maximum}
	}
	query := func(name string, required bool, schema any, description string) map[string]any {
		return map[string]any{"in": "query", "name": name, "required": required, "description": description, "schema": schema}
	}
	user := object([]string{"id", "tenantID", "status", "version"}, map[string]any{
		"id": text(128), "tenantID": text(128), "status": map[string]any{"type": "string"}, "version": map[string]any{"type": "integer", "minimum": 1},
	})
	failure := object([]string{"error"}, map[string]any{
		"error": map[string]any{"type": "string", "enum": []string{"invalid_request", "denied", "not_found", "unavailable", "rate_limited", "misdirected_request", "method_not_allowed"}},
	})
	content := func(schema any) map[string]any {
		return map[string]any{"application/json": map[string]any{"schema": schema}}
	}
	var parameters []any
	var success any
	scheme := "AdminUserListCookie"
	if operation == adminUserGetOperation {
		scheme = "AdminUserGetCookie"
	}
	description := "Explicit opt-in administrative read on the mapped HTTPS tenant. Only the original administrator cookie confers custody; native authentication and authorization derive the actor before the shared administrative quota. Responses are no-store and nosniff."
	if operation == adminUserGetOperation {
		parameters = []any{query("userID", true, text(128), "Exact opaque user ID.")}
		success = object([]string{"user"}, map[string]any{"user": user})
		description += " An unknown user, a user outside the mapped tenant and a refused target all return the same 404."
	} else {
		parameters = []any{
			query("status", true, text(256), "Comma-separated lifecycle statuses to include, 1 to 16."),
			query("limit", true, map[string]any{"type": "integer", "minimum": 1, "maximum": 100}, "Page size."),
			query("cursor", false, text(1024), "Opaque continuation from nextCursor; it grants no access."),
			query("identifierKind", false, text(64), "Identifier kind, together with identifier."),
			query("identifier", false, text(512), "Exact canonical identifier, together with identifierKind."),
		}
		success = object([]string{"users"}, map[string]any{"users": map[string]any{"type": "array", "maxItems": 100, "items": user}, "nextCursor": text(1024)})
		description += " Users the policy refuses are omitted from the page."
	}
	responses := map[string]any{"200": map[string]any{"description": "Safe user projection; no identifiers, field values or credentials.", "content": content(success)}}
	for _, status := range []string{"400", "403", "404", "405", "421", "429", "503"} {
		responses[status] = map[string]any{"description": "Redacted non-success.", "content": content(failure)}
	}
	definition, _ := json.Marshal(map[string]any{
		"operationId": operation, "description": description,
		"security":   []any{map[string]any{scheme: []string{}}},
		"parameters": parameters, "responses": responses,
	})
	component, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": cookie, "description": "Required original administrator session cookie."})
	return &identityhttp.WireOperation{Definition: definition, SecuritySchemes: []identityhttp.WireComponent{{Name: scheme, Definition: component}}}
}
