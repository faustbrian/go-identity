//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/hex"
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

func TestReferencePostgresAuthenticatedAuditSearchHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, auditSearch: true, auditSearchHTTP: true,
	}, true)
}

func proveReferenceAuditSearchHTTPS(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, pools *referenceAuditGetPolicy, policy *referenceAuditSearchPolicy, client *http.Client, base, origin string, messages <-chan string) {
	t.Helper()
	if pools == nil || policy == nil || !strings.HasPrefix(base, "https://") {
		t.Fatal("audit search HTTPS requires selected native pools, exact-predicate policy and genuine TLS")
	}
	grants, err := auditpg.PrivilegeSQL(pools.roles)
	if err != nil {
		t.Fatal("resolve restricted native audit privileges", err)
	}
	if _, err := f.pool.Raw().Exec(ctx, grants); err != nil {
		t.Fatal("grant restricted native audit reader and append-only writer", err)
	}
	grants, err = auditpg.CommittedQueryPrivilegeSQL(pools.roles)
	if err != nil {
		t.Fatal("resolve committed search snapshot reader privileges", err)
	}
	if _, err := f.pool.Raw().Exec(ctx, grants); err != nil {
		t.Fatal("grant restricted reader the committed snapshot functions", err)
	}
	assertReferenceAuditGetPrivileges(t, ctx, pools)
	transport := *client
	transport.Jar = nil
	cookies, csrf := referenceImpersonationAdmin(t, ctx, &transport, base, origin, features, workers, messages, "audit-search-http-investigator")
	if len(cookies) != 1 || cookies[0] == nil || !cookies[0].HttpOnly {
		t.Fatal("audit search HTTPS requires one genuine password/TOTP ordinary-session cookie")
	}
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal("resolve genuine investigator session reader", err)
	}
	actor := organizationHumanFromSession(t, ctx, sessions, cookies, csrf)
	actorA, actorB := "audit-search-http-actor + % [a]", "audit-search-http-actor-b"
	userA, userB := "audit-search-http-hidden-user-a", "audit-search-http-hidden-user-b"
	policy.mu.Lock()
	policy.actor = actor.user
	policy.predicates = map[[2]string]bool{
		{"audit_search_actor", actorA}: true, {"audit_search_actor", actorB}: true,
		{"audit_search_subject", userA}: true, {"audit_search_subject", userB}: true,
		{"audit_search_resource", userA}: true, {"audit_search_resource", userB}: true,
	}
	policy.firstDecisionTime, policy.subjectVisibleAt = time.Time{}, time.Time{}
	policy.mu.Unlock()
	sink, err := auditpg.New(f.pool.Raw(), auditpg.Config{})
	if err != nil {
		t.Fatal("construct migrated audit search fixture writer", err)
	}
	redactor, err := audit.NewRedactor(audit.RedactionRules{AllowedAttributes: []string{"retention.class", "sample"}, AllowedChanges: []string{"sample"}})
	if err != nil {
		t.Fatal("construct explicit search fixture persistence redaction", err)
	}
	from := time.Now().UTC().Truncate(time.Microsecond).Add(-3 * time.Hour)
	seed := func(tenant identity.TenantID, event, eventActor, subject string, minute int) audit.Record {
		t.Helper()
		recordedAt := from.Add(time.Duration(minute) * time.Minute)
		builder, err := audit.NewBuilder(audit.BuilderConfig{Clock: func() time.Time { return recordedAt }})
		if err != nil {
			t.Fatal("construct controlled search chronology", err)
		}
		record, err := builder.Build(audit.RecordInput{
			OccurredAt: from.Add(-time.Duration(minute) * time.Minute), Action: event, Outcome: audit.OutcomeSucceeded,
			Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: eventActor}, Subject: audit.SubjectInput{Type: "user", ID: subject},
			Context: audit.ContextInput{TenantID: string(tenant)}, Description: "audit-search-http-private-description",
			Changes:    audit.ChangeSetInput{After: map[string]string{"sample": "audit-search-http-private-change"}},
			Attributes: map[string]string{"retention.class": "protected", "sample": "audit-search-http-private-attribute"},
		})
		if err != nil {
			t.Fatal("build exact HTTPS search fixture", err)
		}
		record, err = redactor.Redact(ctx, record)
		if err != nil {
			t.Fatal("redact HTTPS fixture before persistence", err)
		}
		if _, err := sink.Append(ctx, record); err != nil {
			t.Fatal("persist canonical indexed HTTPS search fixture", err)
		}
		return record
	}
	second := seed(otpTenant, "identity.session.create", actorB, userB, 3)
	first := seed(otpTenant, "identity.session.create", actorA, userA, 1)
	foreign := seed("audit-search-http-foreign-tenant", "identity.session.create", actorA, userA, 2)
	hidden := seed(otpTenant, "identity.user.ban", actorA, userA, 4)
	privateValues := []string{cookies[0].Value, csrf, foreign.ID(), hidden.ID(), userA, userB, "audit-search-http-private-"}
	array := func(values ...string) string {
		t.Helper()
		encoded, err := json.Marshal(values)
		if err != nil {
			t.Fatal("encode singleton JSON-array query value", err)
		}
		return string(encoded)
	}
	query := url.Values{
		"from": {from.Format(time.RFC3339Nano)}, "to": {from.Add(4 * time.Minute).Format(time.RFC3339Nano)}, "limit": {"1"},
		"eventTypes": {array("identity.session.create")}, "actorIDs": {array(actorB, actorA)},
		"subjectIDs": {array(userB, userA)}, "resourceIDs": {array(userB, userA)},
		"fields": {array("resource.id", "actor.id", "subject.id")},
	}
	clone := func(values url.Values) url.Values {
		copied := make(url.Values, len(values))
		for key, value := range values {
			copied[key] = append([]string(nil), value...)
		}
		return copied
	}
	invoke := func(values url.Values, suppliedCookies []*http.Cookie, mutate func(*http.Request)) (int, []byte) {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/v1/audit/search?"+values.Encode(), nil)
		if err != nil {
			t.Fatal("construct mapped bodyless audit search request", err)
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
			t.Fatal("audit search HTTPS transport unavailable", err)
		}
		data, readErr := io.ReadAll(io.LimitReader(response.Body, 8193))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(data) > 8192 || len(response.Header.Values("Set-Cookie")) != 0 || response.Header.Get("X-CSRF-Token") != "" {
			t.Fatal("audit search violated bounded credential-free response custody")
		}
		if response.TLS == nil || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" || response.Header.Get("Content-Type") != "application/json" || response.Header.Get("Retry-After") != "" {
			t.Fatal("audit search lost TLS, no-store, nosniff or its closed JSON response contract", response.StatusCode)
		}
		for _, private := range privateValues {
			if private != "" && bytes.Contains(data, []byte(private)) {
				t.Fatal("audit search disclosed a credential, foreign record, denied event or raw payload")
			}
		}
		if response.StatusCode != http.StatusOK {
			var denied map[string]json.RawMessage
			if json.Unmarshal(data, &denied) != nil || len(denied) != 1 || denied["error"] == nil {
				t.Fatal("audit search denial disclosed partial fields, cursor, digest or backend diagnostics")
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
			t.Fatal("audit search lacks durable atomic admission and shared quota state", err)
		}
		return counts
	}
	accessCount := func() int {
		t.Helper()
		var count int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM audit.records WHERE tenant_id=$1 AND actor_id=$2 AND action='identity.audit.search'`, otpTenant, string(actor.user)).Scan(&count); err != nil {
			t.Fatal("read independently committed audit search access count", err)
		}
		return count
	}
	quota, before := quotaState(), accessCount()
	status, unauthenticated := invoke(query, nil, nil)
	if status != http.StatusForbidden || quotaState() != quota || accessCount() != before {
		t.Fatal("audit search without the original cookie reached quota or protected access", status)
	}
	alternateCookie := *cookies[0]
	alternateCookie.Name = "__Host-identity_impersonation"
	status, alternate := invoke(query, []*http.Cookie{&alternateCookie}, nil)
	if status != http.StatusForbidden || !bytes.Equal(alternate, unauthenticated) || quotaState() != quota || accessCount() != before {
		t.Fatal("audit search substituted an alternate cookie for original ordinary-session custody", status)
	}
	for _, denied := range []struct {
		name   string
		mutate func(*http.Request)
	}{
		{"authorization alternative", func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+cookies[0].Value) }},
		{"caller tenant override", func(r *http.Request) { r.URL.RawQuery += "&tenantID=audit-search-http-foreign-tenant" }},
		{"GET body", func(r *http.Request) {
			r.Body = io.NopCloser(strings.NewReader("{}"))
			r.ContentLength = 2
		}},
		{"duplicate original cookie", func(r *http.Request) { r.AddCookie(cookies[0]) }},
	} {
		status, _ := invoke(query, cookies, denied.mutate)
		if status != http.StatusBadRequest || quotaState() != quota || accessCount() != before {
			t.Fatal(denied.name, "reached quota or protected access instead of failing before admission", status)
		}
	}
	for _, key := range []string{"from", "to", "limit", "eventTypes", "actorIDs", "subjectIDs", "resourceIDs", "fields"} {
		malformed := clone(query)
		malformed.Add(key, query.Get(key))
		status, _ := invoke(malformed, cookies, nil)
		if status != http.StatusBadRequest || quotaState() != quota || accessCount() != before {
			t.Fatal("duplicate singleton search parameter reached quota or protected access", key, status)
		}
	}
	for _, key := range []string{"eventTypes", "actorIDs", "subjectIDs", "resourceIDs", "fields"} {
		for _, invalid := range []string{`"not-an-array"`, `["value",1]`, `null`} {
			malformed := clone(query)
			malformed.Set(key, invalid)
			status, _ := invoke(malformed, cookies, nil)
			if status != http.StatusBadRequest || quotaState() != quota || accessCount() != before {
				t.Fatal("non-string-array search parameter reached quota or protected access", key, status)
			}
		}
	}
	for _, key := range []string{"from", "to", "limit", "fields", "predicates"} {
		malformed := clone(query)
		if key == "predicates" {
			for _, family := range []string{"eventTypes", "actorIDs", "subjectIDs", "resourceIDs"} {
				malformed.Del(family)
			}
		} else {
			malformed.Del(key)
		}
		status, _ := invoke(malformed, cookies, nil)
		if status != http.StatusBadRequest || quotaState() != quota || accessCount() != before {
			t.Fatal("missing required search input reached quota or protected access", key, status)
		}
	}
	for _, fields := range []string{`[]`, array("actor.id", "actor.id"), array("actor.id", "description")} {
		malformed := clone(query)
		malformed.Set("fields", fields)
		status, _ := invoke(malformed, cookies, nil)
		if status != http.StatusBadRequest || quotaState() != quota || accessCount() != before {
			t.Fatal("empty, duplicate or unregistered projection reached quota or returned partial fields", status)
		}
	}

	status, data := invoke(query, cookies, nil)
	quota[0]++
	quota[1] += 3
	before++
	if status != http.StatusOK || quotaState() != quota || accessCount() != before {
		t.Fatal("first search page did not charge one shared actor/tenant/IP admission and commit one access event", status)
	}
	cursor, digest := assertReferenceAuditSearchHTTPPage(t, data, &first)
	if cursor == "" {
		t.Fatal("first exact limit=1 HTTPS search page omitted its native continuation")
	}
	policy.mu.Lock()
	policy.subjectVisibleAt = policy.firstDecisionTime.Add(time.Nanosecond)
	policy.mu.Unlock()
	late := seed(otpTenant, "identity.session.create", actorA, userA, 2)
	privateValues = append(privateValues, late.ID())
	query.Set("cursor", cursor)
	duplicateCursor := clone(query)
	duplicateCursor.Add("cursor", cursor)
	status, _ = invoke(duplicateCursor, cookies, nil)
	if status != http.StatusBadRequest || quotaState() != quota || accessCount() != before {
		t.Fatal("duplicate singleton cursor reached quota or protected access", status)
	}
	status, data = invoke(query, cookies, nil)
	quota[0]++
	before++
	if status != http.StatusOK || quotaState() != quota || accessCount() != before {
		t.Fatal("search continuation did not charge one shared admission and commit one access event", status)
	}
	if next, continuedDigest := assertReferenceAuditSearchHTTPPage(t, data, &second); next != "" || continuedDigest != digest {
		t.Fatal("search continuation changed its digest, included a late backdated append or failed to terminate")
	}
	policy.mu.Lock()
	policy.subjectVisibleAt = time.Time{}
	policy.mu.Unlock()
	hiddenQuery := clone(query)
	hiddenQuery.Del("cursor")
	hiddenQuery.Del("eventTypes")
	hiddenQuery.Set("from", hidden.RecordedAt().Format(time.RFC3339Nano))
	hiddenQuery.Set("to", hidden.RecordedAt().Format(time.RFC3339Nano))
	status, data = invoke(hiddenQuery, cookies, nil)
	quota[0]++
	before++
	if status != http.StatusOK || quotaState() != quota || accessCount() != before {
		t.Fatal("hidden event search did not charge one admission and commit one protected access", status)
	}
	if next, _ := assertReferenceAuditSearchHTTPPage(t, data, nil); next != "" {
		t.Fatal("hidden event search did not finish with a nonnull empty page")
	}
	excluded := append([]string{first.ID(), second.ID(), late.ID(), cursor, actorA, actorB, query.Get("from"), query.Get("to")}, privateValues...)
	assertReferenceAuditSearchAccessRecords(t, ctx, f, actor.user, []int{1, 1, 0}, excluded)
	policy.mu.Lock()
	policy.predicates[[2]string{"audit_search_actor", actorA}] = false
	policy.mu.Unlock()
	status, denied := invoke(query, cookies, nil)
	if status != http.StatusForbidden || !bytes.Equal(denied, unauthenticated) || quotaState() != quota || accessCount() != before+1 {
		t.Fatal("revoked exact-predicate policy disclosed a continuation or charged quota instead of one protected denial", status)
	}
	assertReferenceAuditSearchAccessRecords(t, ctx, f, actor.user, []int{1, 1, 0}, excluded)
}

func assertReferenceAuditSearchHTTPPage(t *testing.T, data []byte, target *audit.Record) (string, string) {
	t.Helper()
	var envelope map[string]json.RawMessage
	if json.Unmarshal(data, &envelope) != nil || len(envelope) != 3 || envelope["records"] == nil || envelope["nextCursor"] == nil || envelope["queryDigest"] == nil {
		t.Fatal("audit search returned fields outside the closed records/nextCursor/queryDigest envelope")
	}
	var page struct {
		Records     []json.RawMessage `json:"records"`
		NextCursor  string            `json:"nextCursor"`
		QueryDigest string            `json:"queryDigest"`
	}
	if json.Unmarshal(data, &page) != nil || page.Records == nil || len(page.NextCursor) > 1024 {
		t.Fatal("audit search returned null records or an invalid continuation")
	}
	digest, err := hex.DecodeString(page.QueryDigest)
	if err != nil || len(digest) != 32 || page.QueryDigest != hex.EncodeToString(digest) {
		t.Fatal("audit search query digest is not exactly 64 lowercase hexadecimal characters")
	}
	if target == nil {
		if len(page.Records) != 0 {
			t.Fatal("audit search disclosed an event class without its exact grant")
		}
		return page.NextCursor, page.QueryDigest
	}
	if len(page.Records) != 1 {
		t.Fatal("audit search did not return precisely one expected record for limit=1")
	}
	var record map[string]json.RawMessage
	if json.Unmarshal(page.Records[0], &record) != nil || len(record) != 5 {
		t.Fatal("audit search returned fields outside its safe metadata projection")
	}
	for _, name := range []string{"recordID", "tenantID", "eventType", "occurredAt", "fields"} {
		if record[name] == nil {
			t.Fatal("audit search omitted required safe record metadata")
		}
	}
	var projected struct {
		RecordID   string    `json:"recordID"`
		TenantID   string    `json:"tenantID"`
		EventType  string    `json:"eventType"`
		OccurredAt time.Time `json:"occurredAt"`
		Fields     []struct {
			Name     string `json:"name"`
			Value    string `json:"value"`
			Redacted bool   `json:"redacted"`
		} `json:"fields"`
	}
	if json.Unmarshal(page.Records[0], &projected) != nil || projected.RecordID != target.ID() || projected.TenantID != string(otpTenant) || projected.EventType != target.Action() || !projected.OccurredAt.Equal(target.OccurredAt()) || len(projected.Fields) != 3 {
		t.Fatal("audit search lost exact record identity, occurred time or requested projection")
	}
	var fields []map[string]json.RawMessage
	if json.Unmarshal(record["fields"], &fields) != nil || len(fields) != 3 {
		t.Fatal("audit search lost its ordered projected identifier fields")
	}
	for _, field := range fields {
		if len(field) != 3 || field["name"] == nil || field["value"] == nil || field["redacted"] == nil {
			t.Fatal("audit search returned an identifier field outside the closed projection")
		}
	}
	resource, actor, subject := projected.Fields[0], projected.Fields[1], projected.Fields[2]
	if resource.Name != "resource.id" || !resource.Redacted || resource.Value != "" || actor.Name != "actor.id" || actor.Redacted || actor.Value != target.Actor().ID() || subject.Name != "subject.id" || !subject.Redacted || subject.Value != "" {
		t.Fatal("audit search lost requested field order or bypassed original subject/resource redaction")
	}
	return page.NextCursor, page.QueryDigest
}
