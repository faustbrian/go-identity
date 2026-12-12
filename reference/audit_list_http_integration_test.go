//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
)

func TestReferencePostgresAuthenticatedAuditListHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, auditList: true, auditListHTTP: true,
	}, true)
}

func proveReferenceAuditListHTTPS(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, pools *referenceAuditGetPolicy, policy *referenceAuditListPolicy, client *http.Client, base, origin string, messages <-chan string) {
	t.Helper()
	if pools == nil || policy == nil || !strings.HasPrefix(base, "https://") {
		t.Fatal("audit list HTTPS requires selected native pools, investigation policy and genuine TLS")
	}
	grants, err := auditpg.PrivilegeSQL(pools.roles)
	if err != nil {
		t.Fatal("resolve restricted native audit privileges", err)
	}
	if _, err := f.pool.Raw().Exec(ctx, grants); err != nil {
		t.Fatal("grant restricted native audit reader and append-only writer", err)
	}
	snapshotGrants, err := auditpg.CommittedQueryPrivilegeSQL(pools.roles)
	if err != nil {
		t.Fatal("resolve committed snapshot reader privileges", err)
	}
	if _, err := f.pool.Raw().Exec(ctx, snapshotGrants); err != nil {
		t.Fatal("grant restricted reader the committed snapshot functions", err)
	}
	assertReferenceAuditGetPrivileges(t, ctx, pools)
	transport := *client
	transport.Jar = nil
	sink, err := auditpg.New(f.pool.Raw(), auditpg.Config{})
	if err != nil {
		t.Fatal("construct migrated audit fixture writer", err)
	}
	redactor, err := audit.NewRedactor(audit.RedactionRules{AllowedAttributes: []string{"retention.class", "sample"}, AllowedChanges: []string{"sample"}})
	if err != nil {
		t.Fatal("construct explicit fixture persistence redaction", err)
	}
	from := time.Now().UTC().Truncate(time.Microsecond).Add(-3 * time.Hour)
	seed := func(tenant identity.TenantID, event string, recordedAt time.Time) audit.Record {
		t.Helper()
		builder, err := audit.NewBuilder(audit.BuilderConfig{Clock: func() time.Time { return recordedAt }})
		if err != nil {
			t.Fatal("construct controlled recorded-time fixture builder", err)
		}
		record, err := builder.Build(audit.RecordInput{
			OccurredAt: from.Add(time.Hour).Add(-recordedAt.Sub(from)), Action: event, Outcome: audit.OutcomeSucceeded,
			Actor:   audit.ActorInput{Kind: audit.ActorHuman, ID: "audit-list-http-visible-actor"},
			Subject: audit.SubjectInput{Type: "user", ID: "audit-list-http-hidden-subject"},
			Context: audit.ContextInput{TenantID: string(tenant)}, Description: "audit-list-http-private-description",
			Changes:    audit.ChangeSetInput{After: map[string]string{"sample": "audit-list-http-private-change"}},
			Attributes: map[string]string{"retention.class": "protected", "sample": "audit-list-http-private-attribute"},
		})
		if err != nil {
			t.Fatal("build exact HTTPS chronology fixture", err)
		}
		record, err = redactor.Redact(ctx, record)
		if err != nil {
			t.Fatal("redact HTTPS fixture before persistence", err)
		}
		if _, err := sink.Append(ctx, record); err != nil {
			t.Fatal("persist exact HTTPS chronology fixture", err)
		}
		return record
	}
	second := seed(otpTenant, "identity.session.create", from.Add(3*time.Minute))
	first := seed(otpTenant, "identity.session.create", from.Add(time.Minute))
	foreign := seed("audit-list-http-foreign-tenant", "identity.session.create", from.Add(2*time.Minute))
	hidden := seed(otpTenant, "identity.user.ban", from.Add(5*time.Minute))
	const profile = "audit-list-http-investigator"
	admit := func(user identity.UserID) {
		policy.mu.Lock()
		if policy.actors == nil {
			policy.actors = make(map[identity.UserID]bool)
		}
		policy.actors[user] = true
		policy.firstDecisionTime, policy.subjectVisibleAt = time.Time{}, time.Time{}
		policy.mu.Unlock()
	}
	if proveExternalReferenceAuditRead(t, ctx, features, workers, &transport, base, origin, messages, profile,
		from, from.Add(4*time.Minute), []identity.AuditID{identity.AuditID(first.ID()), identity.AuditID(second.ID())}, admit) {
		return
	}
	cookies, csrf := referenceImpersonationAdmin(t, ctx, &transport, base, origin, features, workers, messages, profile)
	if len(cookies) != 1 || cookies[0] == nil || !cookies[0].HttpOnly {
		t.Fatal("audit list HTTPS requires one genuine password/TOTP ordinary session cookie")
	}
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal("resolve genuine investigator session reader", err)
	}
	actor := organizationHumanFromSession(t, ctx, sessions, cookies, csrf)
	admit(actor.user)
	privateValues := []string{cookies[0].Value, csrf, foreign.ID(), hidden.ID(), first.Subject().ID(), "audit-list-http-private-"}
	query := url.Values{"from": {from.Format(time.RFC3339Nano)}, "to": {from.Add(4 * time.Minute).Format(time.RFC3339Nano)}, "limit": {"1"}}
	invoke := func(query url.Values, suppliedCookies []*http.Cookie, mutate func(*http.Request)) (int, []byte) {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/v1/audit/list?"+query.Encode(), nil)
		if err != nil {
			t.Fatal("construct mapped bodyless audit list request", err)
		}
		request.Header.Set("Origin", origin)
		for _, cookie := range suppliedCookies {
			request.AddCookie(cookie)
		}
		if mutate != nil {
			mutate(request)
		}
		response, err := transport.Do(request)
		if err != nil {
			t.Fatal("audit list HTTPS transport unavailable", err)
		}
		data, readErr := io.ReadAll(io.LimitReader(response.Body, 8193))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(data) > 8192 || len(response.Header.Values("Set-Cookie")) != 0 || response.Header.Get("X-CSRF-Token") != "" {
			t.Fatal("audit list violated bounded credential-free response custody")
		}
		if response.TLS == nil || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" || response.Header.Get("Content-Type") != "application/json" || response.Header.Get("Retry-After") != "" {
			t.Fatal("audit list lost TLS, no-store, nosniff or its closed JSON response contract", response.StatusCode)
		}
		for _, private := range privateValues {
			if private != "" && bytes.Contains(data, []byte(private)) {
				t.Fatal("audit list disclosed a credential, foreign record, denied event or raw payload")
			}
		}
		if response.StatusCode != http.StatusOK {
			var denied map[string]json.RawMessage
			if json.Unmarshal(data, &denied) != nil || len(denied) != 1 || denied["error"] == nil {
				t.Fatal("audit list denial disclosed projection data or backend diagnostics")
			}
		}
		return response.StatusCode, data
	}
	quotaState := func() [2]int64 {
		t.Helper()
		var counts [2]int64
		if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM public.rate_limit_atomic_commands),
 (SELECT count(*) FROM public.rate_limit_states)`).Scan(&counts[0], &counts[1]); err != nil {
			t.Fatal("audit list lacks selected durable atomic admission and shared quota state", err)
		}
		return counts
	}
	accessCount := func() int {
		t.Helper()
		var count int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM audit.records WHERE tenant_id=$1 AND actor_id=$2 AND action='identity.audit.list'`, otpTenant, string(actor.user)).Scan(&count); err != nil {
			t.Fatal("read independently committed audit list access count", err)
		}
		return count
	}
	quota, before := quotaState(), accessCount()
	status, unauthenticated := invoke(query, nil, nil)
	if status != http.StatusForbidden || quotaState() != quota || accessCount() != before {
		t.Fatal("audit list without the original cookie reached quota or protected access", status)
	}
	alternateCookie := *cookies[0]
	alternateCookie.Name = "__Host-identity_impersonation"
	status, alternate := invoke(query, []*http.Cookie{&alternateCookie}, nil)
	if status != http.StatusForbidden || !bytes.Equal(alternate, unauthenticated) || quotaState() != quota || accessCount() != before {
		t.Fatal("audit list substituted an alternate cookie for original ordinary-session custody", status)
	}
	for _, denied := range []struct {
		name   string
		mutate func(*http.Request)
	}{
		{"authorization alternative", func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+cookies[0].Value) }},
		{"caller tenant override", func(r *http.Request) { r.URL.RawQuery += "&tenantID=audit-list-http-foreign-tenant" }},
		{"GET body", func(r *http.Request) {
			r.Body = io.NopCloser(strings.NewReader("{}"))
			r.ContentLength = 2
		}},
		{"duplicate original cookie", func(r *http.Request) { r.AddCookie(cookies[0]) }},
	} {
		status, _ := invoke(query, cookies, denied.mutate)
		if status != http.StatusBadRequest || quotaState() != quota || accessCount() != before {
			t.Fatal(denied.name, "reached native quota or protected access instead of failing before admission", status)
		}
	}

	status, data := invoke(query, cookies, nil)
	quota[0]++
	quota[1] += 3
	before++
	if status != http.StatusOK || quotaState() != quota || accessCount() != before {
		t.Fatal("first audit list page did not charge one shared actor/tenant/IP admission and commit one access event", status)
	}
	cursor := assertReferenceAuditListHTTPPage(t, data, &first)
	if cursor == "" {
		t.Fatal("first exact limit=1 HTTPS page omitted its native continuation")
	}
	late := seed(otpTenant, "identity.session.create", from.Add(2*time.Minute))
	privateValues = append(privateValues, late.ID())
	query.Set("cursor", cursor)
	status, data = invoke(query, cookies, nil)
	quota[0]++
	before++
	if status != http.StatusOK || quotaState() != quota || accessCount() != before {
		t.Fatal("continuation did not charge exactly one shared admission and commit one access event", status)
	}
	if next := assertReferenceAuditListHTTPPage(t, data, &second); next != "" {
		t.Fatal("two-page HTTPS traversal included a post-snapshot append or failed to terminate")
	}
	hiddenQuery := url.Values{"from": {hidden.RecordedAt().Format(time.RFC3339Nano)}, "to": {hidden.RecordedAt().Format(time.RFC3339Nano)}, "limit": {"1"}}
	status, data = invoke(hiddenQuery, cookies, nil)
	quota[0]++
	before++
	if status != http.StatusOK || quotaState() != quota || accessCount() != before || assertReferenceAuditListHTTPPage(t, data, nil) != "" {
		t.Fatal("denied event class did not produce an exactly audited empty HTTPS page", status)
	}
	assertReferenceAuditListResources(t, policy)
	excluded := append([]string{first.ID(), second.ID(), late.ID(), cursor, first.Actor().ID(), query.Get("from"), query.Get("to")}, privateValues...)
	assertReferenceAuditListAccessRecords(t, ctx, f, actor.user, []int{1, 1, 0}, excluded)

	policy.mu.Lock()
	policy.actors[actor.user] = false
	policy.mu.Unlock()
	query.Del("cursor")
	status, denied := invoke(query, cookies, nil)
	if status != http.StatusForbidden || !bytes.Equal(denied, unauthenticated) || quotaState() != quota || accessCount() != before+1 {
		t.Fatal("missing current investigation policy disclosed a page or charged quota instead of one protected denial", status)
	}
}

func assertReferenceAuditListHTTPPage(t *testing.T, data []byte, target *audit.Record) string {
	t.Helper()
	var envelope map[string]json.RawMessage
	if json.Unmarshal(data, &envelope) != nil || len(envelope) != 2 || envelope["records"] == nil || envelope["nextCursor"] == nil {
		t.Fatal("audit list returned fields outside the closed records/nextCursor envelope")
	}
	var page struct {
		Records    []json.RawMessage `json:"records"`
		NextCursor string            `json:"nextCursor"`
	}
	if json.Unmarshal(data, &page) != nil || page.Records == nil || len(page.NextCursor) > 1024 {
		t.Fatal("audit list returned null records or an invalid continuation")
	}
	if target == nil {
		if len(page.Records) != 0 {
			t.Fatal("audit list disclosed an event class without its exact grant")
		}
		return page.NextCursor
	}
	if len(page.Records) != 1 {
		t.Fatal("audit list did not return precisely one expected record for limit=1")
	}
	assertReferenceAuditGetHTTPProjection(t, append(append([]byte(`{"record":`), page.Records[0]...), '}'), *target)
	return page.NextCursor
}
