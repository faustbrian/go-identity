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
	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	"github.com/faustbrian/go-identity/reference"
)

func TestReferencePostgresAuthenticatedKeyedAuditRetentionPolicyHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true,
		auditRetentionPolicyAdmin: true, auditRetentionPolicyHTTP: true,
	}, true)
}

func configureReferenceAuditRetentionPolicyHTTP(t *testing.T, c *reference.StoreConfiguration, origin string) {
	t.Helper()
	c.HTTPAuditRetentionPolicyUpdate = &reference.HTTPAuditRetentionPolicyUpdateConfiguration{
		TrustedOrigins: []identityhttp.Origin{identityhttp.Origin(origin)},
		AdminNamespace: "reference-audit-policy-admin", AdminKey: [32]byte{222},
		Denied: func(ctx context.Context, event organizationhttp.AdminRateEvent) error {
			if event.Operation != "identity.audit-retention.policy.update" || event.Reason != "limited" && event.Reason != "unavailable" {
				t.Error("audit policy quota lost its exact operation or redacted denial reason")
			}
			return ctx.Err()
		},
	}
}

func proveReferenceAuditRetentionPolicyHTTPS(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, c reference.StoreConfiguration, selected *referenceAuditRetentionAdministrationPolicy, client *http.Client, base, origin string, messages <-chan string) {
	t.Helper()
	if !strings.HasPrefix(base, "https://") || c.HTTPAuditRetentionPolicyUpdate == nil || c.HTTPRate == nil ||
		c.AuditRetentionPolicyAdministration == nil || c.PasswordSignin == nil || c.PasswordSignin.TOTP == nil || selected == nil {
		t.Fatal("audit policy HTTPS witness requires the selected genuine password/TOTP and durable quota graph")
	}
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	transport := *client
	transport.Jar = nil
	actorCookies, actorCSRF := referenceImpersonationAdmin(t, ctx, &transport, base, origin, features, workers, messages, "audit-policy-http-administrator")
	actor := organizationHumanFromSession(t, ctx, sessions, actorCookies, actorCSRF)
	otherCookies, otherCSRF := referenceImpersonationAdmin(t, ctx, &transport, base, origin, features, workers, messages, "audit-policy-http-unauthorized")
	other := organizationHumanFromSession(t, ctx, sessions, otherCookies, otherCSRF)
	if actor.user == other.user {
		t.Fatal("audit policy HTTPS witness requires independent genuine MFA actors")
	}
	selected.actor = actor.user
	store, err := auditpg.NewRetentionPolicyStore(f.pool.Raw())
	if err != nil {
		t.Fatal(err)
	}
	const day = 24 * time.Hour
	defaults := auditpg.RetentionPolicyDefaults{Standard: 90 * day, Protected: 365 * day}
	bootstrap, err := store.Initialize(ctx, defaults)
	if err != nil || bootstrap.Version != 1 || bootstrap.Standard != defaults.Standard || bootstrap.Protected != defaults.Protected || bootstrap.InitializationAuditID == "" {
		t.Fatal("initialize the durable policy for the selected HTTPS operation", err)
	}
	var now time.Time
	if err := f.pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal("read the primary clock for the exact policy boundary", err)
	}
	proposal := struct {
		ExpectedPolicyVersion uint64 `json:"expectedPolicyVersion"`
		StandardDuration      int64  `json:"standardDuration"`
		ProtectedDuration     int64  `json:"protectedDuration"`
		Reason                string `json:"reason"`
		EffectiveBoundary     string `json:"effectiveBoundary"`
	}{
		ExpectedPolicyVersion: 1, StandardDuration: int64(120*day + time.Nanosecond),
		ProtectedDuration: int64(400*day + time.Nanosecond), Reason: "retention_alignment",
		EffectiveBoundary: now.UTC().Add(-time.Second).Truncate(time.Microsecond).Format(time.RFC3339Nano),
	}
	boundary, err := time.Parse(time.RFC3339Nano, proposal.EffectiveBoundary)
	if err != nil {
		t.Fatal(err)
	}
	invoke := func(body any, cookies []*http.Cookie, requestOrigin, csrf string, keys []string) (int, []byte) {
		t.Helper()
		wire, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		defer clear(wire)
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/audit-retention/policy/update", bytes.NewReader(wire))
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
			t.Fatal("audit policy HTTPS transport unavailable", err)
		}
		data, readErr := io.ReadAll(io.LimitReader(response.Body, 4097))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(data) > 4096 || response.Header.Get("Cache-Control") != "no-store" ||
			response.Header.Get("X-Content-Type-Options") != "nosniff" || len(response.Header.Values("Set-Cookie")) != 0 || response.Header.Get("X-CSRF-Token") != "" {
			t.Fatal("audit policy HTTPS response violated bounded metadata-only custody")
		}
		secrets := []string{actorCookies[0].Value, actorCSRF, otherCookies[0].Value, otherCSRF, proposal.Reason, proposal.EffectiveBoundary}
		secrets = append(secrets, keys...)
		for _, secret := range secrets {
			if secret != "" && bytes.Contains(data, []byte(secret)) {
				t.Fatal("audit policy HTTPS response disclosed an original credential, request key or private proposal")
			}
		}
		if response.Header.Get("Content-Type") == "text/plain; charset=utf-8" {
			if response.StatusCode != http.StatusForbidden || string(data) != "identity.http.origin_denied\n" {
				t.Fatal("audit policy HTTPS returned an unexpected shared-origin denial")
			}
			return response.StatusCode, data
		}
		if response.Header.Get("Content-Type") != "application/json" {
			t.Fatal("audit policy HTTPS returned an undocumented media type")
		}
		var fields map[string]json.RawMessage
		if json.Unmarshal(data, &fields) != nil {
			t.Fatal("audit policy HTTPS did not return a JSON metadata object")
		}
		if response.StatusCode == http.StatusOK {
			if len(fields) != 2 || fields["policyVersion"] == nil || fields["auditID"] == nil {
				t.Fatal("audit policy HTTPS success returned fields outside the safe receipt")
			}
		} else if len(fields) != 1 || fields["error"] == nil {
			t.Fatal("audit policy HTTPS denial disclosed receipt or backend fields")
		}
		return response.StatusCode, data
	}
	effects := func() [6]int64 {
		t.Helper()
		var found [6]int64
		if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM identity.request_key_mappings WHERE namespace=$1),
 (SELECT count(*) FROM identity.commands WHERE tenant_id=$2 AND purpose='identity.audit-retention.policy.update'),
 (SELECT count(*) FROM audit.retention_policy_revisions),
 (SELECT count(*) FROM audit.records WHERE tenant_id=$2 AND action='identity.audit_retention.change_policy' AND outcome=$3),
 (SELECT count(*) FROM public.identity_outbox_bindings b JOIN identity.commands c USING(command_id)
  WHERE c.tenant_id=$2 AND c.purpose='identity.audit-retention.policy.update'),
 (SELECT count(*) FROM public.rate_limit_atomic_commands)`, referenceAuditPolicyKeyNamespace, otpTenant, int64(audit.OutcomeSucceeded)).Scan(&found[0], &found[1], &found[2], &found[3], &found[4], &found[5]); err != nil {
			t.Fatal("read durable HTTPS policy admission, mutation, protected audit, lifecycle and quota effects", err)
		}
		return found
	}
	baseline := effects()
	for _, denial := range []struct {
		name    string
		cookies []*http.Cookie
		origin  string
		csrf    string
		keys    []string
		status  int
	}{
		{"missing Origin", actorCookies, "", actorCSRF, []string{"audit-policy-http-no-origin"}, http.StatusForbidden},
		{"foreign Origin", actorCookies, "https://foreign.example.invalid", actorCSRF, []string{"audit-policy-http-foreign-origin"}, http.StatusForbidden},
		{"missing stored CSRF", actorCookies, origin, "", []string{"audit-policy-http-no-csrf"}, http.StatusForbidden},
		{"wrong stored CSRF", actorCookies, origin, otherCSRF, []string{"audit-policy-http-wrong-csrf"}, http.StatusForbidden},
		{"unauthorized genuine MFA actor", otherCookies, origin, otherCSRF, []string{"audit-policy-http-unauthorized"}, http.StatusForbidden},
		{"missing request key", actorCookies, origin, actorCSRF, nil, http.StatusBadRequest},
		{"duplicate request key", actorCookies, origin, actorCSRF, []string{"audit-policy-http-duplicate", "audit-policy-http-duplicate"}, http.StatusBadRequest},
	} {
		status, _ := invoke(proposal, denial.cookies, denial.origin, denial.csrf, denial.keys)
		current, err := store.Load(ctx)
		if status != denial.status || err != nil || current != bootstrap || effects() != baseline {
			t.Fatal(denial.name, "admitted a native policy effect or charged pre-authentication quota", status, err)
		}
	}
	invalid := proposal
	invalid.StandardDuration = int64(89 * day)
	if status, _ := invoke(invalid, actorCookies, origin, actorCSRF, []string{"audit-policy-http-invalid-duration"}); status != http.StatusBadRequest || effects() != baseline {
		t.Fatal("native-invalid duration was not rejected before any quota or policy effect", status)
	}
	key := []string{"audit-policy-http-exact-update"}
	status, committed := invoke(proposal, actorCookies, origin, actorCSRF, key)
	var receipt struct {
		PolicyVersion uint64 `json:"policyVersion"`
		AuditID       string `json:"auditID"`
	}
	if status != http.StatusOK || json.Unmarshal(committed, &receipt) != nil || receipt.PolicyVersion != 2 || receipt.AuditID == "" {
		t.Fatal("genuine fresh administrator could not commit the keyed HTTPS policy proposal", status)
	}
	want := baseline
	for i := range want {
		want[i]++
	}
	if effects() != want {
		t.Fatal("admitted HTTPS update did not persist exactly one keyed command, revision, protected audit, lifecycle event and quota charge")
	}
	current, err := store.Load(ctx)
	latest, latestErr := store.Latest(ctx)
	if err != nil || latestErr != nil || current.Version != 2 || latest.Version != 2 ||
		current.Standard != time.Duration(proposal.StandardDuration) || current.Protected != time.Duration(proposal.ProtectedDuration) ||
		latest.Standard != current.Standard || latest.Protected != current.Protected || !latest.EffectiveBoundary.Equal(boundary) ||
		current.InitializedAt != bootstrap.InitializedAt || current.InitializationAuditID != bootstrap.InitializationAuditID {
		t.Fatal("HTTPS policy lost its exact greater-than-2^53 nanoseconds, boundary, revision or original bootstrap", err, latestErr)
	}
	var exactProtectedRevision int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*)
 FROM audit.retention_policy_revisions p
 JOIN audit.identity_command_bindings b ON b.command_id=p.command_id AND b.tenant_id=p.tenant_id
 JOIN audit.records a ON a.record_id=b.event_id
 JOIN identity.commands c ON c.command_id=p.command_id
 WHERE p.tenant_id=$1 AND p.version=2 AND p.standard_nanoseconds=$2 AND p.protected_nanoseconds=$3
 AND p.effective_at=$4 AND p.reason=$5 AND b.event_index=0 AND b.retention_policy_version=1
 AND a.record_id=$6 AND a.tenant_id=$1 AND a.actor_id=$7 AND a.action='identity.audit_retention.change_policy'
 AND a.subject_type='audit_retention_policy' AND a.subject_id='deployment' AND a.outcome=$8
 AND convert_from(a.canonical_record,'UTF8')::jsonb #>> '{attributes,retention.class}'='protected'
 AND c.tenant_id=$1 AND c.purpose='identity.audit-retention.policy.update'`, otpTenant, proposal.StandardDuration, proposal.ProtectedDuration, boundary, proposal.Reason, receipt.AuditID, string(actor.user), int64(audit.OutcomeSucceeded)).Scan(&exactProtectedRevision); err != nil || exactProtectedRevision != 1 {
		t.Fatal("HTTPS receipt lacks the exact native revision and original-policy protected audit for its genuine actor", err)
	}
	status, replay := invoke(proposal, actorCookies, origin, actorCSRF, key)
	want[5]++
	if status != http.StatusOK || !bytes.Equal(replay, committed) || effects() != want {
		t.Fatal("exact keyed HTTPS replay changed the protected mutation or original receipt instead of charging only one authenticated attempt", status)
	}
	changed := proposal
	changed.StandardDuration++
	status, _ = invoke(changed, actorCookies, origin, actorCSRF, key)
	want[5]++
	unchanged, err := store.Load(ctx)
	if status != http.StatusConflict || err != nil || unchanged != current || effects() != want {
		t.Fatal("same keyed HTTPS intent with one changed nanosecond did not deny without another protected mutation", status, err)
	}
}
