//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	"github.com/faustbrian/go-identity/reference"
)

const referenceAuditLegalHoldKeyNamespace = "reference-audit-legal-hold-administration"

func TestReferencePostgresAuditLegalHoldHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, auditLegalHoldHTTP: true,
	}, true)
}

// referenceAuditLegalHoldPolicy allows exactly the selected privacy
// administrators to run the three hold operations on holds named hold-*.
type referenceAuditLegalHoldPolicy struct {
	actors   []identity.UserID
	revision authorization.Revision
}

func (p *referenceAuditLegalHoldPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	decision := authorization.Decision{Outcome: authorization.Deny, Revision: p.revision}
	if err := ctx.Err(); err != nil {
		return decision, err
	}
	r := c.Request
	operation := string(r.Action)
	var actor identity.UserID
	for _, candidate := range p.actors {
		if r.Subject.ID == authorization.SubjectID(candidate) {
			actor = candidate
		}
	}
	if actor == "" || c.PolicyRevision != p.revision || r.Tenant != otpTenant || r.Subject.Kind != authorization.SubjectUser ||
		!strings.HasPrefix(operation, "identity.audit-retention.legal-hold.") {
		return decision, nil
	}
	allowed := false
	switch r.Resource.Type {
	case "audit_retention_legal_hold":
		allowed = strings.HasPrefix(string(r.Resource.ID), "hold-")
	case "identity.request-admission":
		admission, _ := r.Resource.Attributes["identity.request.admission"].Bool()
		method, _ := r.Resource.Attributes["identity.request.method"].String()
		namespace, _ := r.Resource.Attributes["identity.request.namespace"].String()
		allowed = r.Resource.ID == authorization.ResourceID(operation) && admission && method == "POST" && namespace == referenceAuditLegalHoldKeyNamespace
	case "identity.user":
		observation, _ := r.Resource.Attributes["identity.command.read-admission"].Bool()
		recovery, _ := r.Resource.Attributes["identity.command.recovery"].Bool()
		record, _ := r.Resource.Attributes["identity.command.record-id"].String()
		command, _ := r.Resource.Attributes["identity.command.id"].String()
		allowed = r.Resource.ID == authorization.ResourceID(actor) && observation != recovery && strings.HasPrefix(record, "hold-") && command != ""
	}
	if allowed {
		decision.Outcome = authorization.Allow
	}
	return decision, nil
}

func configureReferenceAuditLegalHoldHTTP(t *testing.T, c *reference.StoreConfiguration, origin string) *referenceAuditLegalHoldPolicy {
	t.Helper()
	keys := c.OTP.RequestKeys
	keys.Namespace = referenceAuditLegalHoldKeyNamespace
	policy := &referenceAuditLegalHoldPolicy{revision: authorization.Revision(keys.Policy.PolicyVersion)}
	keys.Policy.Authorization = policy
	c.AuditLegalHoldAdministration = &reference.AuditLegalHoldAdministrationConfiguration{
		RequestKeys: keys, Authorities: []string{"court_order"}, Reasons: []string{"litigation"}, ReleaseKey: [32]byte{0x51},
	}
	c.HTTPAuditLegalHold = &reference.HTTPAuditLegalHoldConfiguration{
		TrustedOrigins: []identityhttp.Origin{identityhttp.Origin(origin)},
		AdminNamespace: "reference-audit-legal-hold-admin", AdminKey: [32]byte{0x52},
		Denied: func(ctx context.Context, event organizationhttp.AdminRateEvent) error {
			if !strings.HasPrefix(string(event.Operation), "identity.audit-retention.legal-hold.") {
				t.Error("legal-hold quota lost its exact operation")
			}
			return ctx.Err()
		},
	}
	return policy
}

func proveReferenceAuditLegalHoldHTTPS(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, c reference.StoreConfiguration, selected *referenceAuditLegalHoldPolicy, client *http.Client, base, origin string, messages <-chan string) {
	t.Helper()
	if !strings.HasPrefix(base, "https://") || c.HTTPAuditLegalHold == nil || c.AuditLegalHoldAdministration == nil || selected == nil {
		t.Fatal("legal-hold HTTPS witness requires the selected password/TOTP graph")
	}
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	transport := *client
	transport.Jar = nil
	actorCookies, actorCSRF := referenceImpersonationAdmin(t, ctx, &transport, base, origin, features, workers, messages, "audit-hold-http-administrator")
	actor := organizationHumanFromSession(t, ctx, sessions, actorCookies, actorCSRF)
	otherCookies, otherCSRF := referenceImpersonationAdmin(t, ctx, &transport, base, origin, features, workers, messages, "audit-hold-http-unauthorized")
	other := organizationHumanFromSession(t, ctx, sessions, otherCookies, otherCSRF)
	if actor.user == other.user {
		t.Fatal("legal-hold HTTPS witness requires independent genuine MFA actors")
	}
	selected.actors = []identity.UserID{actor.user}
	store, err := auditpg.NewRetentionPolicyStore(f.pool.Raw())
	if err != nil {
		t.Fatal(err)
	}
	const day = 24 * time.Hour
	if _, err := store.Initialize(ctx, auditpg.RetentionPolicyDefaults{Standard: 90 * day, Protected: 365 * day}); err != nil {
		t.Fatal("initialize the durable policy the hold audits record", err)
	}
	invoke := func(route string, body any, cookies []*http.Cookie, requestOrigin, csrf string, keys []string) (int, []byte) {
		t.Helper()
		wire, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/audit-retention/legal-hold/"+route, bytes.NewReader(wire))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Content-Type", "application/json")
		if requestOrigin != "" {
			request.Header.Set("Origin", requestOrigin)
		}
		if csrf != "" {
			request.Header.Set("X-CSRF-Token", csrf)
		}
		for _, key := range keys {
			request.Header.Add("Idempotency-Key", key)
		}
		for _, cookie := range cookies {
			request.AddCookie(cookie)
		}
		response, err := transport.Do(request)
		if err != nil {
			t.Fatal("legal-hold HTTPS transport unavailable", err)
		}
		data, readErr := io.ReadAll(io.LimitReader(response.Body, 4097))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(data) > 4096 || response.Header.Get("Cache-Control") != "no-store" ||
			response.Header.Get("X-Content-Type-Options") != "nosniff" || len(response.Header.Values("Set-Cookie")) != 0 {
			t.Fatal("legal-hold HTTPS response violated bounded metadata-only custody")
		}
		for _, secret := range append([]string{actorCookies[0].Value, actorCSRF, otherCookies[0].Value, otherCSRF, "court_order", "litigation"}, keys...) {
			if bytes.Contains(data, []byte(secret)) {
				t.Fatal("legal-hold HTTPS response disclosed a credential, request key or private input")
			}
		}
		return response.StatusCode, data
	}
	effects := func() [4]int64 {
		t.Helper()
		var found [4]int64
		if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM audit.legal_hold_revisions WHERE tenant_id=$1),
 (SELECT count(*) FROM identity.commands WHERE tenant_id=$1 AND purpose LIKE 'identity.audit-retention.legal-hold.%'),
 (SELECT count(*) FROM audit.records WHERE tenant_id=$1 AND subject_type='audit_retention_legal_hold' AND outcome=$2),
 (SELECT count(*) FROM public.identity_outbox_bindings b JOIN identity.commands c USING(command_id)
  WHERE c.tenant_id=$1 AND c.purpose LIKE 'identity.audit-retention.legal-hold.%')`, otpTenant, int64(audit.OutcomeSucceeded)).Scan(&found[0], &found[1], &found[2], &found[3]); err != nil {
			t.Fatal("read durable hold, command, audit and lifecycle effects", err)
		}
		return found
	}
	from := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	create := map[string]any{"holdID": "hold-http-1", "authority": "court_order", "reason": "litigation",
		"recordedFrom": from.Format(time.RFC3339Nano), "recordedBefore": from.Add(2 * time.Hour).Format(time.RFC3339Nano)}
	baseline := effects()
	for _, denial := range []struct {
		name    string
		cookies []*http.Cookie
		origin  string
		csrf    string
		keys    []string
		status  int
	}{
		{"missing Origin", actorCookies, "", actorCSRF, []string{"hold-http-no-origin"}, http.StatusForbidden},
		{"wrong stored CSRF", actorCookies, origin, otherCSRF, []string{"hold-http-wrong-csrf"}, http.StatusForbidden},
		{"unauthorized genuine MFA actor", otherCookies, origin, otherCSRF, []string{"hold-http-unauthorized"}, http.StatusForbidden},
		{"missing request key", actorCookies, origin, actorCSRF, nil, http.StatusBadRequest},
	} {
		if status, _ := invoke("create", create, denial.cookies, denial.origin, denial.csrf, denial.keys); status != denial.status || effects() != baseline {
			t.Fatal(denial.name, "admitted a hold effect", status)
		}
	}
	var receipt struct {
		HoldID      string `json:"holdID"`
		HoldVersion uint64 `json:"holdVersion"`
		AuditID     string `json:"auditID"`
	}
	key := []string{"hold-http-create"}
	status, created := invoke("create", create, actorCookies, origin, actorCSRF, key)
	if status != http.StatusOK || json.Unmarshal(created, &receipt) != nil || receipt.HoldID != "hold-http-1" || receipt.HoldVersion != 1 || receipt.AuditID == "" {
		t.Fatal("genuine privacy administrator could not create the hold", status, string(created))
	}
	if status, replay := invoke("create", create, actorCookies, origin, actorCSRF, key); status != http.StatusOK || !bytes.Equal(replay, created) {
		t.Fatal("exact keyed create replay changed the original receipt", status)
	}
	update := map[string]any{"holdID": "hold-http-1", "expectedVersion": 1, "authority": "court_order", "reason": "litigation", "recordIDs": []string{"record-a"}}
	if status, _ := invoke("update", update, actorCookies, origin, actorCSRF, []string{"hold-http-update"}); status != http.StatusOK {
		t.Fatal("update of the active hold failed", status)
	}
	if status, _ := invoke("update", update, actorCookies, origin, actorCSRF, []string{"hold-http-update-stale"}); status != http.StatusConflict {
		t.Fatal("stale update was not a conflict", status)
	}
	unauthorizedUpdate := map[string]any{"holdID": "hold-http-1", "expectedVersion": 2, "authority": "court_order", "reason": "litigation", "recordIDs": []string{"record-b"}}
	before := effects()
	if status, _ := invoke("update", unauthorizedUpdate, otherCookies, origin, otherCSRF, []string{"hold-http-other-update"}); status != http.StatusForbidden || effects() != before {
		t.Fatal("an unauthorized administrator's update was not refused without effect", status)
	}
	release := map[string]any{"holdID": "hold-http-1", "expectedVersion": 2, "authority": "court_order", "reason": "litigation"}
	if status, _ := invoke("release", release, otherCookies, origin, otherCSRF, nil); status != http.StatusForbidden || effects() != before {
		t.Fatal("an unauthorized administrator's release was not refused without effect", status)
	}
	if status, _ := invoke("release", release, actorCookies, origin, actorCSRF, []string{"hold-http-release-key"}); status != http.StatusBadRequest {
		t.Fatal("release with an Idempotency-Key was not refused", status)
	}
	status, released := invoke("release", release, actorCookies, origin, actorCSRF, nil)
	if status != http.StatusOK || json.Unmarshal(released, &receipt) != nil || receipt.HoldID != "hold-http-1" || receipt.HoldVersion != 3 {
		t.Fatal("release of the active hold failed", status, string(released))
	}
	if status, repeat := invoke("release", release, actorCookies, origin, actorCSRF, nil); status != http.StatusOK || !bytes.Equal(repeat, released) {
		t.Fatal("repeating the release did not replay its original receipt", status)
	}
	// A refused release binds only its own session. Releasing hold-http-2
	// at version 2 while it is at version 1 conflicts; once it reaches
	// version 2, that session repeating the release replays the refusal,
	// but a second administrator releases the version.
	second2 := map[string]any{"holdID": "hold-http-2", "authority": "court_order", "reason": "litigation", "recordIDs": []string{"record-c"}}
	if status, _ := invoke("create", second2, actorCookies, origin, actorCSRF, []string{"hold-http-create-2"}); status != http.StatusOK {
		t.Fatal("create of a second hold failed", status)
	}
	early := map[string]any{"holdID": "hold-http-2", "expectedVersion": 2, "authority": "court_order", "reason": "litigation"}
	if status, _ := invoke("release", early, actorCookies, origin, actorCSRF, nil); status != http.StatusConflict {
		t.Fatal("a release of a future version was not a conflict", status)
	}
	update2 := map[string]any{"holdID": "hold-http-2", "expectedVersion": 1, "authority": "court_order", "reason": "litigation", "recordIDs": []string{"record-e"}}
	if status, _ := invoke("update", update2, actorCookies, origin, actorCSRF, []string{"hold-http-update-2"}); status != http.StatusOK {
		t.Fatal("update of the second hold failed", status)
	}
	if status, _ := invoke("release", early, actorCookies, origin, actorCSRF, nil); status != http.StatusConflict {
		t.Fatal("the same session's refused release did not replay its refusal", status)
	}
	// The previously unauthorized administrator is now granted, so the
	// release comes from a different actor and session.
	selected.actors = append(selected.actors, other.user)
	if status, otherRelease := invoke("release", early, otherCookies, origin, otherCSRF, nil); status != http.StatusOK || json.Unmarshal(otherRelease, &receipt) != nil || receipt.HoldID != "hold-http-2" || receipt.HoldVersion != 3 {
		t.Fatal("a second administrator could not release the version a refused attempt named", status, string(otherRelease))
	}
	past := map[string]any{"holdID": "hold-http-3", "authority": "court_order", "reason": "litigation", "recordIDs": []string{"record-d"},
		"expiresAt": time.Now().UTC().Add(-time.Minute).Truncate(time.Second).Format(time.RFC3339Nano)}
	before = effects()
	if status, _ := invoke("create", past, actorCookies, origin, actorCSRF, []string{"hold-http-past"}); status != http.StatusBadRequest || effects() != before {
		t.Fatal("a hold with a past expiry was not refused without effect", status)
	}
	// Exhaust the shared administrative actor budget with admitted but
	// refused updates; the next attempt is rate limited with a retry hint.
	limited := false
	for i := 0; i < 40 && !limited; i++ {
		status, _ := invoke("update", update, actorCookies, origin, actorCSRF, []string{"hold-http-budget-" + strings.Repeat("x", i+1)})
		limited = status == http.StatusTooManyRequests
	}
	if !limited {
		t.Fatal("the shared administrative budget never limited the hold routes")
	}
	var state string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT state FROM audit.legal_hold_revisions WHERE tenant_id=$1 AND hold_id='hold-http-1' ORDER BY version DESC LIMIT 1`, otpTenant).Scan(&state); err != nil || state != "released" {
		t.Fatal("the hold did not end released", state, err)
	}
}
