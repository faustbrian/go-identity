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

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/reference"
)

func TestReferencePostgresSelfSessionRevoke(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, sessionSelfDeviceList: true, sessionSelfRevoke: true})
}

// Reuses the genuine registered user's two ordinary password signins and the
// initialized TLS reference graph. No synthetic authenticated session is seeded.
func proveReferenceSelfSessionRevoke(t *testing.T, ctx context.Context, features reference.FeatureSet, client *http.Client, base, origin string, cookies []*http.Cookie, proof string, fresh func(...string) ([]*http.Cookie, string)) {
	t.Helper()
	transport := *client
	transport.Jar = nil
	transport.Timeout = 5 * time.Second
	sibling, siblingProof := fresh()
	if len(cookies) == 0 || len(sibling) == 0 || proof == "" || siblingProof == "" {
		t.Fatal("retained revocation requires two genuine password-cookie logins")
	}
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
			t.Fatal("retained session request failed", err)
		}
		payload, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(payload) > 16384 || len(response.Header.Values("Set-Cookie")) != 0 || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Fatal("retained revocation lost bounded private response custody")
		}
		secrets := []string{proof, siblingProof}
		for _, cookie := range append(append([]*http.Cookie{}, cookies...), sibling...) {
			secrets = append(secrets, cookie.Value)
		}
		for _, secret := range secrets {
			if secret != "" && bytes.Contains(payload, []byte(secret)) {
				t.Fatal("retained revocation disclosed credential custody")
			}
		}
		return response, payload
	}
	read := func(presented []*http.Cookie) (sessionhttp.GetResponse, string) {
		t.Helper()
		response, payload := call(http.MethodGet, "/v1/session/get", presented, "", nil)
		var got sessionhttp.GetResponse
		if response.StatusCode != 200 || json.Unmarshal(payload, &got) != nil {
			t.Fatal("actual retained session GET failed", response.StatusCode)
		}
		version := response.Header.Get("X-Session-Version")
		if got.Authenticated {
			n, err := strconv.ParseUint(version, 10, 64)
			if err != nil || n == 0 || version != strconv.FormatUint(n, 10) || got.Session == nil || got.Principal == nil {
				t.Fatal("actual session version is not canonical")
			}
		}
		return got, version
	}
	callerBefore, _ := read(cookies)
	siblingBefore, siblingOwnVersion := read(sibling)
	if !callerBefore.Authenticated || !siblingBefore.Authenticated || callerBefore.Session.ID == siblingBefore.Session.ID || !reflect.DeepEqual(callerBefore.Principal, siblingBefore.Principal) {
		t.Fatal("expected two genuine sibling sessions")
	}
	legacyResponse, legacyPayload := call(http.MethodGet, "/v1/session/list?limit=100", cookies, "", nil)
	falseResponse, falsePayload := call(http.MethodGet, "/v1/session/list?limit=100&includeVersion=false", cookies, "", nil)
	var legacy struct {
		Sessions []map[string]json.RawMessage `json:"sessions"`
	}
	if legacyResponse.StatusCode != 200 || falseResponse.StatusCode != 200 || !bytes.Equal(legacyPayload, falsePayload) || json.Unmarshal(legacyPayload, &legacy) != nil {
		t.Fatal("unselected ordinary list response changed")
	}
	for _, device := range legacy.Sessions {
		if len(device) != 6 || device["version"] != nil {
			t.Fatal("unselected ordinary list disclosed a version or changed its closed DTO")
		}
	}
	listResponse, listPayload := call(http.MethodGet, "/v1/session/list?limit=100&includeVersion=true", cookies, "", nil)
	type versionedDevice struct {
		referenceSelfSessionListDevice
		Version string `json:"version"`
	}
	var page struct {
		Sessions []versionedDevice `json:"sessions"`
	}
	if listResponse.StatusCode != 200 || json.Unmarshal(listPayload, &page) != nil {
		t.Fatal("caller cannot list the retained sibling")
	}
	var targetID, version string
	for _, device := range page.Sessions {
		if device.SessionID == siblingBefore.Session.ID && !device.Current && !device.Inactive {
			targetID, version = device.SessionID, device.Version
		}
	}
	if targetID == "" || version != siblingOwnVersion {
		t.Fatal("authorized versioned current list omitted sibling's exact owned ID/version")
	}
	body := func(id, expected string) []byte {
		wire, err := json.Marshal(map[string]string{"sessionID": id, "expectedVersion": expected})
		if err != nil {
			t.Fatal(err)
		}
		return wire
	}
	unchanged := func() {
		t.Helper()
		caller, _ := read(cookies)
		other, _ := read(sibling)
		if !reflect.DeepEqual(callerBefore, caller) || !reflect.DeepEqual(siblingBefore, other) {
			t.Fatal("denied retained revocation changed protected sessions")
		}
	}
	staleVersion, _ := strconv.ParseUint(version, 10, 64)
	denied := []struct {
		name               string
		cookies            []*http.Cookie
		proof, id, version string
		status             int
	}{
		{"stale target", cookies, proof, targetID, strconv.FormatUint(staleVersion+1, 10), 409},
		{"missing proof", cookies, "", targetID, version, 403},
		{"sibling proof", cookies, siblingProof, targetID, version, 403},
		{"absent source", nil, proof, targetID, version, 400},
		{"foreign target", cookies, proof, "unowned-session", version, 403},
	}
	for _, test := range denied {
		t.Run(test.name, func(t *testing.T) {
			response, payload := call(http.MethodPost, "/v1/session/revoke-one", test.cookies, test.proof, body(test.id, test.version))
			var out map[string]json.RawMessage
			if response.StatusCode != test.status || json.Unmarshal(payload, &out) != nil || out["disposition"] != nil {
				t.Fatal("denied request was not a redacted non-success", response.StatusCode)
			}
			unchanged()
		})
	}
	type result struct {
		Disposition   string                       `json:"disposition"`
		CommandID     identity.CommandID           `json:"commandID"`
		CommitOutcome string                       `json:"commitOutcome"`
		Recovery      *sessionhttp.SignOutRecovery `json:"recovery"`
		Error         string                       `json:"error"`
	}
	response, payload := call(http.MethodPost, "/v1/session/revoke-one", cookies, proof, body(targetID, version))
	var revoked result
	if response.StatusCode != 200 || json.Unmarshal(payload, &revoked) != nil || revoked.Disposition != "revoked" || revoked.CommitOutcome != "committed" || revoked.CommandID == "" || revoked.Recovery == nil || revoked.Error != "" {
		t.Fatal("selected sibling was not confirmed revoked", response.StatusCode)
	}
	siblingAfter, _ := read(sibling)
	callerAfter, _ := read(cookies)
	if siblingAfter.Authenticated || siblingAfter.Session != nil || siblingAfter.Principal != nil || !reflect.DeepEqual(callerBefore, callerAfter) {
		t.Fatal("revocation failed to isolate retained sibling from original caller")
	}
	owner, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	q := revoked.Recovery
	query := identity.RecoveryQuery{CommandID: q.CommandID, TenantID: q.TenantID, UserID: q.UserID, ActorID: q.ActorID, ActorKind: q.ActorKind, OperationID: q.OperationID, RecordID: q.RecordID}
	access := authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{Subject: authorization.Subject{ID: authorization.SubjectID(callerAfter.Principal.UserID), Kind: authorization.SubjectUser}, Tenant: authorization.TenantID(callerAfter.Principal.TenantID), Action: authorization.Action(q.OperationID), Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(callerAfter.Principal.UserID)}}}
	for range 2 {
		historical, err := owner.RecoverSignOut(ctx, query, access)
		if err != nil || historical.Outcome != identity.CommitOutcomeCommitted || historical.Binding.CommandID != revoked.CommandID || historical.Binding.RecordID != siblingBefore.Session.ID {
			t.Fatal("original-command recovery lost its exact historical target", err)
		}
	}
	afterRecovery, _ := read(cookies)
	if !reflect.DeepEqual(callerBefore, afterRecovery) {
		t.Fatal("historical recovery changed current caller")
	}
	response, payload = call(http.MethodPost, "/v1/session/revoke-one", cookies, proof, body(targetID, version))
	var repeat result
	if response.StatusCode != 200 || json.Unmarshal(payload, &repeat) != nil || repeat.Disposition != "already-revoked" || repeat.CommandID != "" || repeat.Recovery != nil || repeat.CommitOutcome != "none" {
		t.Fatal("retained repeat minted a second command or lost already-revoked disposition", response.StatusCode)
	}
}
