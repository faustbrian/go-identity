package identitytest

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// SCIMManagedConnectionUpdateMapping retains one caller-selected native mapping.
// The selected HTTP profile accepts exactly one writable userName mapping and
// optionally one writable displayName mapping, with distinct visible-ASCII
// targets of 1..128 bytes. Sources, targets and order are never normalized.
// A target is an intent, not proof of configured ownership or write authority.
type SCIMManagedConnectionUpdateMapping struct {
	Source   string
	Target   string
	Writable bool
}

// Format withholds selected mapping intent.
func (SCIMManagedConnectionUpdateMapping) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.SCIMManagedConnectionUpdateMapping([REDACTED])")
}

// MarshalJSON denies implicit export of selected mapping intent.
func (SCIMManagedConnectionUpdateMapping) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "scim_managed_connection_update_serialization"}
}

// MarshalText denies implicit textual export of selected mapping intent.
func (SCIMManagedConnectionUpdateMapping) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "scim_managed_connection_update_serialization"}
}

// SCIMManagedConnectionUpdateRequest selects one original managed SCIM mapping
// update. Client and Origin use PasswordLoginRequest's canonical verified-loopback
// TLS profile, restricted to HTTP/1. Client.Jar must be the caller's nonnil
// isolated browser jar containing its ordinary session. The helper borrows that
// same jar; it neither manufactures cookie authority nor adopts a replacement
// synchronizer. Do not mutate inputs/client configuration or concurrently share
// the jar with another session dialog during the call.
//
// CSRF is the original stored session synchronizer. RequestKey is the exact
// original 1..256-byte HTTP token key. OrganizationID and ConnectionID are
// canonical nonzero 128-bit native IDs. ProviderID is the original 1..128-byte
// visible-ASCII selection without slash, backslash, question mark or hash.
// ExpectedVersion is 1..MaxUint64-1 so the native owner can create one successor.
// Mappings retain the original selected order, source, target and writable flag.
// DeprovisionPolicy must be the selected native profile's "remove-membership";
// the helper supplies no default and chooses no policy or mapping target.
//
// Retain all original inputs after uncertainty. Only an explicit caller repeat
// requests native keyed recovery. Validation grants no fresh org:scim-write
// authority; the server owns authentication, admission and attributed results.
type SCIMManagedConnectionUpdateRequest struct {
	Client            *http.Client
	Origin            string
	CSRF              string
	RequestKey        string
	OrganizationID    string
	ProviderID        string
	ConnectionID      string
	ExpectedVersion   uint64
	Mappings          []SCIMManagedConnectionUpdateMapping
	DeprovisionPolicy string
}

// Format withholds original browser custody and selected update intent.
func (SCIMManagedConnectionUpdateRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.SCIMManagedConnectionUpdateRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed credentials and intent.
func (SCIMManagedConnectionUpdateRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "scim_managed_connection_update_serialization"}
}

// MarshalText denies implicit textual export of borrowed credentials and intent.
func (SCIMManagedConnectionUpdateRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "scim_managed_connection_update_serialization"}
}

// IdentitytestSCIMManagedConnectionUpdate sends exactly one POST to
// /v1/scim/connection-update with only organizationID, providerID, connectionID,
// expectedVersion, mappings and deprovisionPolicy. It is unavailable outside
// tests. It uses the original browser jar, exact Origin, original stored CSRF
// and original Idempotency-Key. It sends no bearer or alternate authority,
// creates no proof/key, follows no redirect and never automatically retries.
// The body is not replayable. This is not a credential rotation, directory
// repair or discovery operation.
//
// The original response is returned unread and untranslated, including denial,
// conflict, redirects and uncertain outcomes. Nil error means HTTP completed,
// not that native admission or a mapping update succeeded. Interpret the native
// result and promptly close its body. Never log or serialize the response: its
// Request retains cookie, synchronizer, key and intent. Response cookies pass
// through the borrowed jar's own policy; response synchronizers are not adopted.
//
// Earlier context/client deadlines win over the shared eight-second bound,
// including response reads. Test cleanup closes the response, cancels remaining
// IO and closes only cloned idle connections, not the original client/jar or
// server state. Errors contain fixed text or original context errors, never
// transport details, URLs, credentials, IDs, mapping targets or response bodies.
func IdentitytestSCIMManagedConnectionUpdate(owner testing.TB, ctx context.Context, req SCIMManagedConnectionUpdateRequest) (*http.Response, error) {
	if !testing.Testing() || owner == nil || (reflect.ValueOf(owner).Kind() == reflect.Pointer && reflect.ValueOf(owner).IsNil()) {
		return nil, identity.InvalidInputError{Field: "owner"}
	}
	owner.Helper()
	if ctx == nil {
		return nil, identity.InvalidInputError{Field: "context"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	invalid := identity.InvalidInputError{Field: "scim_managed_connection_update"}
	origin, transport, err := validateVerifiedLoopbackClient(req.Client, req.Origin)
	if err != nil {
		return nil, invalid
	}
	if req.Client.Jar == nil || (reflect.ValueOf(req.Client.Jar).Kind() == reflect.Pointer && reflect.ValueOf(req.Client.Jar).IsNil()) {
		return nil, invalid
	}
	// Transport.Clone may initialize caller-owned HTTP/2 state. The original
	// browser mutation/recovery profile must remain HTTP/1, as in username_rename.go.
	protocols := transport.Protocols
	if transport.ForceAttemptHTTP2 || protocols != nil && (!protocols.HTTP1() || protocols.HTTP2() || protocols.UnencryptedHTTP2()) {
		return nil, invalid
	}
	if _, err := session.ParseCSRFToken(req.CSRF); err != nil {
		return nil, invalid
	}
	if _, err := identity.NewIdempotencyKey([]byte(req.RequestKey)); err != nil {
		return nil, invalid
	}
	body, err := scimManagedConnectionUpdateBody(req)
	if err != nil {
		return nil, err
	}
	ctx, cancel, client := newLoginClient(owner, ctx, req.Client, transport)
	owned := client.Transport.(*http.Transport)
	owned.Protocols = new(http.Protocols)
	owned.Protocols.SetHTTP1(true)
	owned.ForceAttemptHTTP2 = false
	owned.TLSNextProto = nil
	owned.TLSClientConfig.NextProtos = []string{"http/1.1"}
	response, err := sendSCIMManagedConnectionUpdate(owner, ctx, client, origin, req, body)
	if err != nil {
		cancel()
		owned.CloseIdleConnections()
		return nil, err
	}
	return response, nil
}

func scimManagedConnectionUpdateBody(req SCIMManagedConnectionUpdateRequest) ([]byte, error) {
	invalid := identity.InvalidInputError{Field: "scim_managed_connection_update"}
	if _, err := identity.ParseSubjectID(req.OrganizationID); err != nil {
		return nil, invalid
	}
	// go-scim's ParseConnectionID uses the public identity subject parser.
	if _, err := identity.ParseSubjectID(req.ConnectionID); err != nil {
		return nil, invalid
	}
	if !scimUpdateVisibleASCII(req.ProviderID) || strings.ContainsAny(req.ProviderID, "/\\?#") || req.ExpectedVersion == 0 || req.ExpectedVersion == math.MaxUint64 || req.DeprovisionPolicy != "remove-membership" || len(req.Mappings) < 1 || len(req.Mappings) > 2 {
		return nil, invalid
	}
	type mapping struct {
		Source   string `json:"source"`
		Target   string `json:"target"`
		Writable bool   `json:"writable"`
	}
	mappings := make([]mapping, len(req.Mappings))
	hasUserName := false
	for i, item := range req.Mappings {
		// http/scim/managed_mapping_update.go closes the selected sources and
		// policy; go-scim's NewMappingSet requires distinct bounded ASCII targets.
		if (item.Source != "userName" && item.Source != "displayName") || !item.Writable || !scimUpdateVisibleASCII(item.Target) {
			return nil, invalid
		}
		for _, previous := range req.Mappings[:i] {
			if previous.Source == item.Source || previous.Target == item.Target {
				return nil, invalid
			}
		}
		hasUserName = hasUserName || item.Source == "userName"
		mappings[i] = mapping{Source: item.Source, Target: item.Target, Writable: item.Writable}
	}
	if !hasUserName {
		return nil, invalid
	}
	body, err := json.Marshal(struct {
		OrganizationID    string    `json:"organizationID"`
		ProviderID        string    `json:"providerID"`
		ConnectionID      string    `json:"connectionID"`
		ExpectedVersion   uint64    `json:"expectedVersion"`
		Mappings          []mapping `json:"mappings"`
		DeprovisionPolicy string    `json:"deprovisionPolicy"`
	}{req.OrganizationID, req.ProviderID, req.ConnectionID, req.ExpectedVersion, mappings, req.DeprovisionPolicy})
	if err != nil || len(body) > 4096 {
		return nil, invalid
	}
	return body, nil
}

func scimUpdateVisibleASCII(value string) bool {
	if len(value) < 1 || len(value) > 128 {
		return false
	}
	for i := range len(value) {
		if value[i] < 0x21 || value[i] > 0x7e {
			return false
		}
	}
	return true
}

func sendSCIMManagedConnectionUpdate(owner testing.TB, ctx context.Context, client *http.Client, origin *url.URL, input SCIMManagedConnectionUpdateRequest, body []byte) (*http.Response, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, origin.String()+"/v1/scim/connection-update", bytes.NewReader(body))
	if err != nil {
		return nil, identity.InvalidInputError{Field: "scim_managed_connection_update"}
	}
	request.Header.Set("Origin", origin.String())
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-CSRF-Token", input.CSRF)
	request.Header.Set("Idempotency-Key", input.RequestKey)
	// Native original-key recovery does not authorize net/http to replay a
	// sent body after uncertain IO; the caller alone chooses an explicit repeat.
	request.GetBody = nil
	response, err := client.Do(request)
	if err != nil {
		return nil, passwordLoginError(ctx)
	}
	if err := ctx.Err(); err != nil {
		_ = response.Body.Close()
		return nil, err
	}
	owner.Cleanup(func() { _ = response.Body.Close() })
	return response, nil
}
