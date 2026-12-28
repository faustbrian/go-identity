//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
)

func TestReferencePostgresSelfSessionRevokeSet(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, sessionSelfDeviceList: true, sessionSelfRevoke: true, sessionSelfRevokeSet: true,
	})
}

// Borrow the initialized TLS graph and actual password signins. Subject CAS
// input comes from the guarded primary session owner, not a second store.
func proveReferenceSelfSessionRevokeSet(t *testing.T, ctx context.Context, c reference.StoreConfiguration, features reference.FeatureSet, client *http.Client, base, origin string, cookies []*http.Cookie, proof string, fresh func(...string) ([]*http.Cookie, string)) {
	t.Helper()
	if c.Session == nil || client == nil || fresh == nil || len(cookies) == 0 || proof == "" {
		t.Fatal("set revocation requires the original password-cookie fixture")
	}
	attributes, err := c.Session.Native.Cookie.DeletionAttributes()
	if err != nil {
		t.Fatal(err)
	}
	owner, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	transport := *client
	transport.Jar = nil
	transport.Timeout = 5 * time.Second
	sibling, siblingProof := fresh()
	if len(sibling) == 0 || siblingProof == "" {
		t.Fatal("set revocation requires a genuine sibling password signin")
	}
	secrets := []string{proof, siblingProof}
	remember := func(selected []*http.Cookie) {
		for _, cookie := range selected {
			if cookie != nil {
				secrets = append(secrets, cookie.Value)
			}
		}
	}
	remember(cookies)
	remember(sibling)
	call := func(method, path string, presented []*http.Cookie, csrf string, body []byte) (*http.Response, []byte) {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, method, base+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		for _, cookie := range presented {
			request.AddCookie(cookie)
		}
		if body != nil {
			request.Header.Set("Origin", origin)
			request.Header.Set("Content-Type", "application/json")
		}
		if csrf != "" {
			request.Header.Set("X-CSRF-Token", csrf)
		}
		response, err := transport.Do(request)
		if err != nil {
			t.Fatal("set revocation HTTPS request failed", err)
		}
		payload, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(payload) > 16384 || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Fatal("set revocation lost bounded private response custody")
		}
		for _, secret := range secrets {
			if secret != "" && bytes.Contains(payload, []byte(secret)) {
				t.Fatal("set revocation disclosed credential custody")
			}
		}
		return response, payload
	}
	read := func(presented []*http.Cookie) sessionhttp.GetResponse {
		t.Helper()
		response, payload := call(http.MethodGet, "/v1/session/get", presented, "", nil)
		var result sessionhttp.GetResponse
		if response.StatusCode != http.StatusOK || len(response.Header.Values("Set-Cookie")) != 0 || json.Unmarshal(payload, &result) != nil {
			t.Fatal("actual original-cookie session GET failed", response.StatusCode)
		}
		return result
	}
	original := read(cookies)
	other := read(sibling)
	if !original.Authenticated || !other.Authenticated || original.Session == nil || other.Session == nil || original.Principal == nil || !reflect.DeepEqual(original.Principal, other.Principal) || original.Session.ID == other.Session.ID {
		t.Fatal("set revocation requires two active sessions belonging to the same registered user")
	}
	native := func() session.GetResult {
		t.Helper()
		var selected *http.Cookie
		for _, cookie := range cookies {
			if cookie != nil && cookie.Name == attributes.Name {
				if selected != nil {
					t.Fatal("ambiguous original cookie fixture")
				}
				selected = cookie
			}
		}
		if selected == nil {
			t.Fatal("original cookie fixture omitted the selected native credential")
		}
		token, err := session.ParseToken(selected.Value)
		if err != nil {
			t.Fatal("original password signin returned an invalid session token")
		}
		credential, err := session.NewCredential(session.CredentialCookie, token)
		if err != nil {
			t.Fatal(err)
		}
		result, err := owner.Get(ctx, session.GetRequest{TenantID: original.Principal.TenantID, Credential: credential})
		if err != nil || !result.Authenticated || result.ValidateAt(time.Now()) != nil {
			t.Fatal("guarded original-cookie primary projection unavailable", err)
		}
		return result
	}
	before := native()
	beforeSpec, err := before.Session.Bindings()
	if err != nil || beforeSpec.SessionID != original.Session.ID || beforeSpec.UserID != original.Principal.UserID {
		t.Fatal("native projection disagrees with original HTTPS session")
	}
	beforeAuthority, err := beforeSpec.Authority.Bindings()
	if err != nil || beforeAuthority.User.Version == 0 {
		t.Fatal("guarded primary projection omitted subject CAS version")
	}
	list := func() []struct {
		referenceSelfSessionListDevice
		Version string `json:"version"`
	} {
		t.Helper()
		response, payload := call(http.MethodGet, "/v1/session/list?limit=100&includeVersion=true", cookies, "", nil)
		var page struct {
			Sessions []struct {
				referenceSelfSessionListDevice
				Version string `json:"version"`
			} `json:"sessions"`
			NextCursor string `json:"nextCursor"`
		}
		if response.StatusCode != http.StatusOK || len(response.Header.Values("Set-Cookie")) != 0 || json.Unmarshal(payload, &page) != nil || page.Sessions == nil || page.NextCursor != "" {
			t.Fatal("bounded fixture inventory is unavailable or incomplete", response.StatusCode)
		}
		for _, device := range page.Sessions {
			version, err := strconv.ParseUint(device.Version, 10, 64)
			if err != nil || version == 0 || device.Version != strconv.FormatUint(version, 10) || device.Inactive {
				t.Fatal("active owned inventory lost canonical row versions")
			}
		}
		return page.Sessions
	}
	initialPage := list()
	var foundCurrent, foundSibling bool
	for _, device := range initialPage {
		foundCurrent = foundCurrent || device.SessionID == original.Session.ID && device.Current && device.Version == strconv.FormatUint(beforeSpec.Version, 10)
		foundSibling = foundSibling || device.SessionID == other.Session.ID && !device.Current
	}
	if !foundCurrent || !foundSibling {
		t.Fatal("actual owned inventory omitted original or sibling")
	}
	body := func(fields map[string]any) []byte {
		wire, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		return wire
	}
	for _, operation := range []struct {
		path string
		all  bool
	}{{"/v1/session/revoke-other", false}, {"/v1/session/revoke-all", true}} {
		for _, denied := range []struct {
			name    string
			cookies []*http.Cookie
			proof   string
			current string
			status  int
		}{
			{"absent source", nil, proof, original.Session.ID, 400},
			{"wrong source", cookies, proof, other.Session.ID, 403},
			{"absent proof", cookies, "", original.Session.ID, 403},
			{"sibling proof", cookies, siblingProof, original.Session.ID, 403},
		} {
			fields := map[string]any{"currentSessionID": denied.current}
			if operation.all {
				fields["includeCurrent"] = true
				fields["expectedSubjectVersion"] = strconv.FormatUint(beforeAuthority.User.Version, 10)
			}
			response, payload := call(http.MethodPost, operation.path, denied.cookies, denied.proof, body(fields))
			var result map[string]json.RawMessage
			if response.StatusCode != denied.status || len(response.Header.Values("Set-Cookie")) != 0 || json.Unmarshal(payload, &result) != nil || result["error"] == nil || result["revokedCount"] != nil || result["subjectVersion"] != nil || result["currentSessionRevoked"] != nil {
				t.Fatal(operation.path, denied.name, "returned success metadata or cookie mutation", response.StatusCode)
			}
			if !reflect.DeepEqual(original, read(cookies)) || !reflect.DeepEqual(other, read(sibling)) || !reflect.DeepEqual(initialPage, list()) {
				t.Fatal(operation.path, denied.name, "changed original or sibling state")
			}
			deniedNative := native()
			deniedSpec, err := deniedNative.Session.Bindings()
			if err != nil || !reflect.DeepEqual(beforeSpec, deniedSpec) {
				t.Fatal(operation.path, denied.name, "changed the original primary source version or bindings")
			}
		}
	}
	type result struct {
		CommandID             identity.CommandID           `json:"commandID"`
		CommitOutcome         string                       `json:"commitOutcome"`
		Recovery              *sessionhttp.SignOutRecovery `json:"recovery"`
		RevokedCount          *uint32                      `json:"revokedCount"`
		SubjectVersion        string                       `json:"subjectVersion"`
		SessionVersion        string                       `json:"sessionVersion"`
		CurrentSessionRevoked *bool                        `json:"currentSessionRevoked"`
		Error                 string                       `json:"error"`
	}
	assertCommitted := func(response *http.Response, payload []byte, operation string, count int, version uint64, include bool) {
		t.Helper()
		var got result
		if response.StatusCode != http.StatusOK || json.Unmarshal(payload, &got) != nil {
			t.Fatal("set revocation did not return a readable success", response.StatusCode)
		}
		if got.Error != "" || got.CommandID == "" || got.CommitOutcome != "committed" || got.Recovery == nil {
			t.Fatal("set revocation did not confirm the original command's commit")
		}
		if got.RevokedCount == nil || int(*got.RevokedCount) != count || got.CurrentSessionRevoked == nil || *got.CurrentSessionRevoked != include {
			t.Fatal("set revocation returned the wrong bounded count or source disposition")
		}
		if got.SubjectVersion != strconv.FormatUint(beforeAuthority.User.Version, 10) || got.SessionVersion != strconv.FormatUint(version, 10) {
			t.Fatal("set revocation returned the wrong source or subject version")
		}
		q := got.Recovery
		if q.CommandID != got.CommandID || q.TenantID != original.Principal.TenantID || q.UserID != original.Principal.UserID || q.ActorID != identity.ActorID(original.Principal.UserID) || q.ActorKind != "user" || q.OperationID != operation || q.RecordID != original.Session.ID {
			t.Fatal("set revocation lost original-command scoped recovery")
		}
	}
	response, payload := call(http.MethodPost, "/v1/session/revoke-other", cookies, proof, body(map[string]any{"currentSessionID": original.Session.ID}))
	assertCommitted(response, payload, "identity.session.revoke-other", len(initialPage)-1, beforeSpec.Version+1, false)
	if len(response.Header.Values("Set-Cookie")) != 0 || !reflect.DeepEqual(original, read(cookies)) {
		t.Fatal("revoke-other changed the original cookie or its authentication lifetime")
	}
	if revoked := read(sibling); revoked.Authenticated || revoked.Session != nil || revoked.Principal != nil {
		t.Fatal("revoke-other left the genuine sibling cookie usable")
	}
	after := native()
	afterSpec, err := after.Session.Bindings()
	if err != nil {
		t.Fatal("preserved original lost its primary session projection")
	}
	afterAuthority, err := afterSpec.Authority.Bindings()
	if err != nil {
		t.Fatal("preserved original lost its primary authority projection")
	}
	wantAuthority := beforeAuthority
	wantAuthority.Session.Version++
	if afterSpec.Version != beforeSpec.Version+1 || afterAuthority != wantAuthority {
		t.Fatal("revoke-other did not preserve subject authority and advance only the source session")
	}
	afterSpec.Version, afterSpec.Authority = beforeSpec.Version, beforeSpec.Authority
	if !reflect.DeepEqual(beforeSpec, afterSpec) {
		t.Fatal("revoke-other replaced original authentication, bearer or lifetime state")
	}
	if page := list(); len(page) != 1 || page[0].SessionID != original.Session.ID || !page[0].Current || page[0].Version != strconv.FormatUint(beforeSpec.Version+1, 10) {
		t.Fatal("revoke-other inventory did not retain only the original session successor")
	}
	preservedSibling, preservedProof := fresh()
	remember(preservedSibling)
	secrets = append(secrets, preservedProof)
	if next := read(preservedSibling); !next.Authenticated || next.Session == nil || next.Session.ID == original.Session.ID {
		t.Fatal("preserving revoke-all requires a fresh genuine sibling")
	}
	preserveSource := native()
	preserveSpec, err := preserveSource.Session.Bindings()
	if err != nil {
		t.Fatal("preserving revoke-all lost its primary session projection")
	}
	preserveAuthority, err := preserveSpec.Authority.Bindings()
	if err != nil {
		t.Fatal("preserving revoke-all lost its primary authority projection")
	}
	response, payload = call(http.MethodPost, "/v1/session/revoke-all", cookies, proof, body(map[string]any{
		"currentSessionID": original.Session.ID, "includeCurrent": false,
		"expectedSubjectVersion": strconv.FormatUint(preserveAuthority.User.Version, 10),
	}))
	assertCommitted(response, payload, "identity.session.revoke-all", 1, preserveSpec.Version+1, false)
	if len(response.Header.Values("Set-Cookie")) != 0 || !reflect.DeepEqual(original, read(cookies)) {
		t.Fatal("preserving revoke-all changed the original cookie or authentication lifetime")
	}
	if revoked := read(preservedSibling); revoked.Authenticated || revoked.Session != nil || revoked.Principal != nil {
		t.Fatal("preserving revoke-all left its genuine sibling cookie usable")
	}
	preservedSource := native()
	preservedSpec, err := preservedSource.Session.Bindings()
	if err != nil || preservedSpec.Version != preserveSpec.Version+1 {
		t.Fatal("preserving revoke-all did not advance the exact original source version")
	}
	preservedAuthority, err := preservedSpec.Authority.Bindings()
	wantPreservedAuthority := preserveAuthority
	wantPreservedAuthority.Session.Version++
	if err != nil || preservedAuthority != wantPreservedAuthority {
		t.Fatal("preserving revoke-all changed authority outside the source session")
	}
	preservedSpec.Version, preservedSpec.Authority = preserveSpec.Version, preserveSpec.Authority
	if !reflect.DeepEqual(preserveSpec, preservedSpec) {
		t.Fatal("preserving revoke-all replaced original authentication, bearer or lifetime state")
	}
	if page := list(); len(page) != 1 || page[0].SessionID != original.Session.ID || !page[0].Current || page[0].Version != strconv.FormatUint(preserveSpec.Version+1, 10) {
		t.Fatal("preserving revoke-all inventory did not retain only its original source successor")
	}
	lastSibling, lastProof := fresh()
	remember(lastSibling)
	secrets = append(secrets, lastProof)
	if last := read(lastSibling); !last.Authenticated || last.Session == nil || last.Session.ID == original.Session.ID {
		t.Fatal("revoke-all requires a fresh genuine sibling")
	}
	current := native()
	currentSpec, err := current.Session.Bindings()
	if err != nil {
		t.Fatal("revoke-all source lost its primary session projection")
	}
	currentAuthority, err := currentSpec.Authority.Bindings()
	if err != nil {
		t.Fatal("revoke-all source lost its primary authority projection")
	}
	response, payload = call(http.MethodPost, "/v1/session/revoke-all", cookies, proof, body(map[string]any{
		"currentSessionID": original.Session.ID, "includeCurrent": true,
		"expectedSubjectVersion": strconv.FormatUint(currentAuthority.User.Version, 10),
	}))
	assertCommitted(response, payload, "identity.session.revoke-all", 2, currentSpec.Version+1, true)
	deleted := response.Cookies()
	if len(deleted) != 1 || deleted[0].Name != attributes.Name || deleted[0].Value != "" || deleted[0].MaxAge >= 0 || deleted[0].Path != attributes.Path || deleted[0].Domain != "" || !deleted[0].Secure || !deleted[0].HttpOnly || deleted[0].SameSite != attributes.SameSite {
		t.Fatal("included-current revocation did not delete only its selected host cookie")
	}
	for _, selected := range [][]*http.Cookie{cookies, lastSibling} {
		if revoked := read(selected); revoked.Authenticated || revoked.Session != nil || revoked.Principal != nil {
			t.Fatal("confirmed revoke-all left an included original or sibling usable")
		}
	}
}

// The enterprise set rows: an enterprise-signed-in browser revokes its other
// sessions and keeps its own, or revokes all including its own and is then
// signed out. OAuth2 and OIDC compose the set executor differently in
// Reference (a dedicated constructor versus the SSOOIDC field), so both run.
func TestReferencePostgresEnterpriseOAuth2SessionRevokeOtherHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, organization: true, enterpriseOAuth2: true, sessionSelfRevokeSet: true,
	})
}

func TestReferencePostgresEnterpriseOAuth2SessionRevokeAllHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, organization: true, enterpriseOAuth2: true, sessionSelfRevokeSet: true, enterpriseSessionRevokeAll: true,
	})
}

func TestReferencePostgresEnterpriseOIDCSessionRevokeOtherHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, organization: true, enterpriseOIDC: true, sessionSelfRevokeSet: true,
	})
}

func TestReferencePostgresEnterpriseOIDCSessionRevokeAllHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, organization: true, enterpriseOIDC: true, sessionSelfRevokeSet: true, enterpriseSessionRevokeAll: true,
	})
}

// proveReferenceEnterpriseSessionRevokeSet revokes the enterprise caller's
// other sessions, or with all every session including its own, over HTTPS
// with its own cookie and CSRF proof. Revoke-other keeps the caller
// authenticated; after revoke-all its cookie no longer authenticates and a
// protected route answers 401.
func proveReferenceEnterpriseSessionRevokeSet(t *testing.T, ctx context.Context, features reference.FeatureSet, base *http.Client, origin string, cookie *http.Cookie, csrf string, all bool) {
	t.Helper()
	transport := *base
	transport.Jar = nil
	transport.Timeout = 5 * time.Second
	call := func(method, path string, body []byte) (*http.Response, []byte) {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, method, origin+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		request.AddCookie(cookie)
		if body != nil {
			request.Header.Set("Origin", origin)
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("X-CSRF-Token", csrf)
		}
		response, err := transport.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		payload, err := io.ReadAll(io.LimitReader(response.Body, 16385))
		if closeErr := response.Body.Close(); err != nil || closeErr != nil {
			t.Fatal("enterprise set revocation response", err, closeErr)
		}
		return response, payload
	}
	read := func() sessionhttp.GetResponse {
		t.Helper()
		response, payload := call(http.MethodGet, "/v1/session/get", nil)
		var got sessionhttp.GetResponse
		if response.StatusCode != http.StatusOK || json.Unmarshal(payload, &got) != nil {
			t.Fatal("enterprise session GET failed", response.StatusCode)
		}
		return got
	}
	before := read()
	if !before.Authenticated || before.Session == nil {
		t.Fatal("enterprise caller is not authenticated before revoke-other")
	}
	fields, path := map[string]any{"currentSessionID": before.Session.ID}, "/v1/session/revoke-other"
	if all {
		fields["includeCurrent"] = true
		// The subject CAS input comes from the guarded primary session owner.
		owner, err := features.Sessions()
		if err != nil {
			t.Fatal(err)
		}
		token, err := session.ParseToken(cookie.Value)
		if err != nil {
			t.Fatal("enterprise sign-in returned an invalid session token")
		}
		credential, err := session.NewCredential(session.CredentialCookie, token)
		if err != nil {
			t.Fatal(err)
		}
		native, err := owner.Get(ctx, session.GetRequest{TenantID: before.Principal.TenantID, Credential: credential})
		if err != nil || !native.Authenticated {
			t.Fatal("enterprise primary session projection unavailable", err)
		}
		spec, err := native.Session.Bindings()
		if err != nil {
			t.Fatal(err)
		}
		vector, err := spec.Authority.Bindings()
		if err != nil || vector.User.Version == 0 {
			t.Fatal("enterprise session has no subject version", err)
		}
		fields["expectedSubjectVersion"] = strconv.FormatUint(vector.User.Version, 10)
		path = "/v1/session/revoke-all"
	}
	wire, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	response, payload := call(http.MethodPost, path, wire)
	var got struct {
		CommitOutcome         string  `json:"commitOutcome"`
		CurrentSessionRevoked *bool   `json:"currentSessionRevoked"`
		RevokedCount          *uint32 `json:"revokedCount"`
		Error                 string  `json:"error"`
	}
	if response.StatusCode != http.StatusOK || json.Unmarshal(payload, &got) != nil || got.Error != "" || got.CommitOutcome != "committed" || got.CurrentSessionRevoked == nil || *got.CurrentSessionRevoked != all || got.RevokedCount == nil {
		t.Fatal("an enterprise-signed-in browser could not revoke its session set", path, response.StatusCode, got.Error)
	}
	after := read()
	if !all {
		if !after.Authenticated || after.Session == nil || after.Session.ID != before.Session.ID {
			t.Fatal("revoke-other ended the enterprise caller's own session")
		}
		return
	}
	if after.Authenticated || after.Session != nil {
		t.Fatal("revoke-all left the enterprise caller's own session authenticated")
	}
	// The probe is a well-formed revoke-other body, so the route reaches
	// authentication: the revoked cookie is refused there.
	probe, err := json.Marshal(map[string]any{"currentSessionID": before.Session.ID})
	if err != nil {
		t.Fatal(err)
	}
	if refused, body := call(http.MethodPost, "/v1/session/revoke-other", probe); refused.StatusCode != http.StatusUnauthorized {
		t.Fatal("a protected session route did not refuse the revoked enterprise cookie as unauthenticated", refused.StatusCode, string(body))
	}
}
