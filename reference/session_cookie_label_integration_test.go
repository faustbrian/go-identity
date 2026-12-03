//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

// Invoke from the existing afterEmailSignin hook, after genuine registration,
// email confirmation and password signin. No alternate server or store is used.
func proveReferenceCookieLabelKeyed(t *testing.T, ctx context.Context, client *http.Client, base, origin string, user identity.UserID, cookies []*http.Cookie, originalProof string) {
	t.Helper()
	authority, err := url.Parse(origin)
	if err != nil || authority.Scheme != "https" || authority.Host == "" || authority.Path != "" || authority.RawQuery != "" || authority.Fragment != "" || !strings.HasPrefix(base, "https://") || client == nil || len(cookies) != 1 || cookies[0] == nil || originalProof == "" {
		t.Fatal("cookie-label journey requires genuine original HTTPS browser custody")
	}
	if _, err := session.ParseToken(cookies[0].Value); err != nil {
		t.Fatal("cookie-label journey lacks its original session credential")
	}
	if _, err := session.ParseCSRFToken(originalProof); err != nil {
		t.Fatal("cookie-label journey lacks its original synchronizer")
	}
	originalCookie := *cookies[0]
	transport := *client
	transport.Jar = nil
	transport.Timeout = 5 * time.Second
	transport.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	proofs := []string{originalProof}
	call := func(method, path, proof, key string, body []byte) (*http.Response, []byte, map[string]json.RawMessage) {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, method, base+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal("cookie-label HTTPS request construction failed")
		}
		request.Host = authority.Host
		request.AddCookie(&originalCookie)
		if body != nil {
			request.Header.Set("Origin", origin)
			request.Header.Set("Content-Type", "application/json")
		}
		if proof != "" {
			request.Header.Set("X-CSRF-Token", proof)
		}
		if key != "" {
			if len(key) < 16 || len(key) > 128 {
				t.Fatal("cookie-label journey request key is outside its wire bounds")
			}
			if _, err := identity.NewIdempotencyKey([]byte(key)); err != nil {
				t.Fatal("cookie-label journey request key is invalid")
			}
			request.Header.Set("Idempotency-Key", key)
		}
		response, err := transport.Do(request)
		if err != nil {
			t.Fatal("cookie-label HTTPS request failed")
		}
		payload, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		var fields map[string]json.RawMessage
		if readErr != nil || closeErr != nil || len(payload) > 16384 || json.Unmarshal(payload, &fields) != nil || fields == nil || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Fatal("cookie-label response lost bounded cleanup, safe JSON or privacy headers")
		}
		if path != "/v1/session/signout" && len(response.Header.Values("Set-Cookie")) != 0 {
			t.Fatal("cookie-label update/read replaced or renewed the original cookie")
		}
		if next := response.Header.Get("X-CSRF-Token"); next != "" {
			proofs = append(proofs, next)
		}
		for _, secret := range append(append([]string{}, proofs...), originalCookie.Value) {
			if bytes.Contains(payload, []byte(secret)) {
				t.Fatal("cookie-label JSON disclosed original credential or synchronizer custody")
			}
		}
		return response, payload, fields
	}
	read := func() (sessionhttp.GetResponse, uint64) {
		t.Helper()
		response, payload, _ := call(http.MethodGet, "/v1/session/get", "", "", nil)
		var current sessionhttp.GetResponse
		if response.StatusCode != http.StatusOK || json.Unmarshal(payload, &current) != nil || response.Header.Get("X-CSRF-Token") != "" {
			t.Fatal("actual original session GET failed or disclosed a synchronizer")
		}
		if !current.Authenticated {
			if current.Principal != nil || current.Session != nil || current.Anonymous != nil || current.Enrichment != nil || response.Header.Get("X-Session-Version") != "" {
				t.Fatal("signed-out original credential disclosed authenticated metadata")
			}
			return current, 0
		}
		version, err := strconv.ParseUint(response.Header.Get("X-Session-Version"), 10, 64)
		if err != nil || version == 0 || response.Header.Get("X-Session-Version") != strconv.FormatUint(version, 10) || current.Session == nil || current.Principal == nil || current.Principal.UserID != user || string(current.Principal.TenantID) != otpTenant {
			t.Fatal("original session GET lacks its exact registered owner and canonical current version")
		}
		return current, version
	}
	before, version := read()
	if !before.Authenticated || version > ^uint64(0)-2 {
		t.Fatal("genuine password signin did not deliver an editable original session")
	}
	unchanged := func(expectedVersion uint64) {
		t.Helper()
		current, gotVersion := read()
		if gotVersion != expectedVersion || !reflect.DeepEqual(current, before) {
			t.Fatal("cookie-label operation changed the original identity, activity, lifetime or refresh projection")
		}
	}
	body := func(expectedVersion uint64, label string) []byte {
		t.Helper()
		wire, err := json.Marshal(struct {
			SessionID       string `json:"sessionID"`
			ExpectedVersion uint64 `json:"expectedVersion"`
			DeviceLabel     string `json:"deviceLabel"`
		}{before.Session.ID, expectedVersion, label})
		if err != nil {
			t.Fatal("cookie-label request JSON encoding failed")
		}
		return wire
	}
	type updateResponse struct {
		CommandID     string `json:"commandID"`
		CommitOutcome string `json:"commitOutcome"`
		Session       *struct {
			ID      string `json:"id"`
			Version uint64 `json:"version"`
		} `json:"session"`
		Device *struct {
			SessionID  string    `json:"sessionID"`
			Label      string    `json:"label"`
			LastSeenAt time.Time `json:"lastSeenAt"`
			ExpiresAt  time.Time `json:"expiresAt"`
			Current    bool      `json:"current"`
			Inactive   bool      `json:"inactive"`
		} `json:"device"`
	}
	freshCommit := func(key, proof string, wire []byte, expectedVersion uint64, label string) (string, string) {
		t.Helper()
		response, payload, fields := call(http.MethodPost, "/v1/session/update", proof, key, wire)
		var result updateResponse
		decoder := json.NewDecoder(bytes.NewReader(payload))
		decoder.DisallowUnknownFields()
		if response.StatusCode != http.StatusOK || decoder.Decode(&result) != nil || len(fields) != 4 || result.CommitOutcome != "committed" || result.Session == nil || result.Device == nil {
			t.Fatal("original cookie-label edit did not return its exact fresh commit projection", response.StatusCode)
		}
		if _, err := identity.ParseCommandID(result.CommandID); err != nil {
			t.Fatal("fresh cookie-label commit lacks its canonical command identity")
		}
		d := result.Device
		if result.Session.ID != before.Session.ID || result.Session.Version != expectedVersion || d.SessionID != before.Session.ID || d.Label != label || !d.Current || d.Inactive || !d.LastSeenAt.Equal(before.Session.LastActivityAt) || !d.ExpiresAt.Equal(before.Session.ExpiresAt) {
			t.Fatal("fresh cookie-label commit changed the original session or safe device lifetime")
		}
		next := response.Header.Get("X-CSRF-Token")
		if len(response.Header.Values("X-CSRF-Token")) != 1 || len(response.Header.Values("X-Session-Version")) != 1 || response.Header.Get("X-Session-Version") != strconv.FormatUint(expectedVersion, 10) || next == proof || next == originalProof {
			t.Fatal("fresh cookie-label commit lost distinct canonical replacement proof/version delivery")
		}
		if _, err := session.ParseCSRFToken(next); err != nil {
			t.Fatal("fresh cookie-label replacement synchronizer is malformed")
		}
		unchanged(expectedVersion)
		return result.CommandID, next
	}
	const setKey = "m38-reference-cookie-label-set"
	setBody := body(version, "Work laptop")
	commandID, currentProof := freshCommit(setKey, originalProof, setBody, version+1, "Work laptop")
	response, _, fields := call(http.MethodPost, "/v1/session/update", originalProof, setKey, setBody)
	if response.StatusCode != http.StatusForbidden || len(fields) != 1 || fields["error"] == nil || response.Header.Get("X-CSRF-Token") != "" || response.Header.Get("X-Session-Version") != "" {
		t.Fatal("retired original proof observed command metadata or obtained replacement custody", response.StatusCode)
	}
	unchanged(version + 1)
	response, payload, fields := call(http.MethodPost, "/v1/session/update", currentProof, setKey, setBody)
	var replay updateResponse
	if response.StatusCode != http.StatusOK || json.Unmarshal(payload, &replay) != nil || len(fields) != 2 || replay.CommandID != commandID || replay.CommitOutcome != "committed" || replay.Session != nil || replay.Device != nil || response.Header.Get("X-CSRF-Token") != "" || response.Header.Get("X-Session-Version") != "" {
		t.Fatal("current-proof exact keyed retry changed intent or redelivered fresh session/proof metadata", response.StatusCode)
	}
	unchanged(version + 1)
	response, _, fields = call(http.MethodPost, "/v1/session/update", currentProof, setKey, body(version, "Changed intent"))
	if response.StatusCode != http.StatusConflict || len(fields) != 1 || fields["error"] == nil || response.Header.Get("X-CSRF-Token") != "" || response.Header.Get("X-Session-Version") != "" {
		t.Fatal("changed-label same-key request disclosed command identity or replacement proof", response.StatusCode)
	}
	unchanged(version + 1)
	clearID, clearProof := freshCommit("m38-reference-cookie-label-clear", currentProof, body(version+1, ""), version+2, "")
	if clearID == commandID || clearProof == currentProof {
		t.Fatal("new-key original label clear reused the earlier command or synchronizer")
	}
	response, payload, _ = call(http.MethodPost, "/v1/session/signout", clearProof, "", []byte("{}"))
	var signedOut sessionhttp.SignOutResponse
	if response.StatusCode != http.StatusOK || json.Unmarshal(payload, &signedOut) != nil || !signedOut.SignedOut || signedOut.ClearBearer || signedOut.Error != "" || signedOut.CommitOutcome != "committed" || signedOut.Recovery == nil || signedOut.Recovery.RecordID != before.Session.ID || signedOut.Recovery.UserID != user || string(signedOut.Recovery.TenantID) != otpTenant || signedOut.Recovery.OperationID != "identity.session.revoke-one" {
		t.Fatal("fresh clear synchronizer did not sign out the actual original session", response.StatusCode)
	}
	deleted := response.Cookies()
	if len(deleted) != 1 || deleted[0].Name != originalCookie.Name || deleted[0].Value != "" || deleted[0].MaxAge != -1 || deleted[0].Path != originalCookie.Path || deleted[0].Domain != originalCookie.Domain || deleted[0].Secure != originalCookie.Secure || deleted[0].HttpOnly != originalCookie.HttpOnly || deleted[0].SameSite != originalCookie.SameSite || response.Header.Get("X-CSRF-Token") != "" {
		t.Fatal("original-session signout did not clear only its selected cookie scope")
	}
	if retired, retiredVersion := read(); retired.Authenticated || retiredVersion != 0 {
		t.Fatal("signed-out original cookie still authenticated after genuine label set and clear")
	}
}

func TestReferencePostgresCookieLabelKeyed(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, sessionCookieLabel: true})
}

type referenceCookieLabelPolicy struct{}

func (referenceCookieLabelPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	r := c.Request
	if string(r.Tenant) == otpTenant && c.PolicyRevision == 9 && r.Subject.Kind == authorization.SubjectUser && r.Action == "identity.session.update" {
		own := r.Resource.Type == "identity.user" && string(r.Resource.ID) == string(r.Subject.ID)
		admission := r.Resource.Type == "identity.request-admission" && string(r.Resource.ID) == string(r.Action)
		if own || admission {
			return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
		}
	}
	return (referenceRegistrationPolicy{}).Decide(ctx, c)
}
