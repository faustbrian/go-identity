//go:build integration

package reference_test

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	"github.com/jackc/pgx/v5"
)

func TestReferencePostgresAuthenticatedAuditSearch(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, auditSearch: true,
	}, true)
}

type referenceAuditSearchPolicy struct {
	mu                  sync.Mutex
	actor               identity.UserID
	predicates          map[[2]string]bool
	observed            []authorization.Resource
	firstDecisionTime   time.Time
	subjectVisibleAt    time.Time
	exportInvestigation identity.InvestigationID
	exportDenyTarget    bool
	exportDenyField     bool
	exportDenyEvent     bool
	exportDenySubject   bool
}

func (p *referenceAuditSearchPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	decision := authorization.Decision{Outcome: authorization.Deny, Revision: 9}
	if err := ctx.Err(); err != nil {
		return decision, err
	}
	r := c.Request
	if c.PolicyRevision != 9 || r.Tenant != otpTenant || r.Subject.Kind != authorization.SubjectUser ||
		p.actor == "" || r.Subject.ID != authorization.SubjectID(p.actor) ||
		(r.Action != "identity.audit.search" && r.Action != "identity.audit.list" && (r.Action != "identity.audit.export" || p.exportInvestigation == "")) {
		return decision, nil
	}
	p.observed = append(p.observed, r.Resource)
	allowed := false
	switch r.Resource.Type {
	case "audit_investigation":
		allowed = r.Resource.ID == authorization.ResourceID(otpTenant) || r.Action == "identity.audit.export" && r.Resource.ID == authorization.ResourceID(p.exportInvestigation)
		if r.Action == "identity.audit.export" && p.exportDenyTarget {
			allowed = false
		}
		if allowed && p.firstDecisionTime.IsZero() {
			p.firstDecisionTime = r.Environment.Time
		}
	case "audit_event":
		allowed = r.Resource.ID == "identity.session.create" && (r.Action != "identity.audit.export" || !p.exportDenyEvent)
	case "audit_search_actor", "audit_search_subject", "audit_search_resource":
		allowed = p.predicates[[2]string{string(r.Resource.Type), string(r.Resource.ID)}]
	case "audit_field":
		if reflect.DeepEqual(r.Resource.Attributes, authorization.Attributes{
			"identity.audit.event-type": authorization.StringValue("identity.session.create"),
		}) {
			switch r.Resource.ID {
			case "actor.id", "resource.id":
				allowed = r.Action != "identity.audit.export" || !p.exportDenyField
			case "subject.id":
				allowed = !p.subjectVisibleAt.IsZero() && !r.Environment.Time.Before(p.subjectVisibleAt) &&
					(r.Action != "identity.audit.export" || !p.exportDenySubject)
			}
		}
	case "identity.request-admission":
		admission, _ := r.Resource.Attributes["identity.request.admission"].Bool()
		method, _ := r.Resource.Attributes["identity.request.method"].String()
		namespace, _ := r.Resource.Attributes["identity.request.namespace"].String()
		allowed = r.Action == "identity.audit.export" && r.Resource.ID == "identity.audit.export" && admission && method == "POST" && namespace == "reference-test-audit-export"
	case "identity.user":
		observation, _ := r.Resource.Attributes["identity.command.read-admission"].Bool()
		recovery, _ := r.Resource.Attributes["identity.command.recovery"].Bool()
		record, _ := r.Resource.Attributes["identity.command.record-id"].String()
		command, _ := r.Resource.Attributes["identity.command.id"].String()
		allowed = r.Action == "identity.audit.export" && r.Resource.ID == authorization.ResourceID(p.actor) && observation != recovery && record == string(p.exportInvestigation) && command != ""
	}
	if allowed {
		decision.Outcome = authorization.Allow
	}
	return decision, nil
}

func proveReferenceAuditSearch(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, pools *referenceAuditGetPolicy, policy *referenceAuditSearchPolicy, client *http.Client, base, origin string, messages <-chan string) {
	t.Helper()
	if pools == nil || policy == nil {
		t.Fatal("audit search requires the native restricted audit pools and selected exact-predicate policy")
	}
	grants, err := auditpg.PrivilegeSQL(pools.roles)
	if err != nil {
		t.Fatal("resolve restricted native audit search grants", err)
	}
	if _, err := f.pool.Raw().Exec(ctx, grants); err != nil {
		t.Fatal("grant migrated append-only audit writer and reader privileges", err)
	}
	grants, err = auditpg.CommittedQueryPrivilegeSQL(pools.roles)
	if err != nil {
		t.Fatal("resolve native committed search snapshot grants", err)
	}
	if _, err := f.pool.Raw().Exec(ctx, grants); err != nil {
		t.Fatal("grant migrated native committed snapshot functions", err)
	}
	assertReferenceAuditGetPrivileges(t, ctx, pools)
	transport := *client
	transport.Jar = nil
	cookies, csrf := referenceImpersonationAdmin(t, ctx, &transport, base, origin, features, workers, messages, "audit-search-investigator")
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal("resolve genuine password/TOTP investigator session", err)
	}
	actor := organizationHumanFromSession(t, ctx, sessions, cookies, csrf)
	if len(cookies) != 1 || cookies[0] == nil || !cookies[0].HttpOnly {
		t.Fatal("audit search requires one genuine ordinary password/TOTP cookie")
	}
	token, err := session.ParseToken(cookies[0].Value)
	if err != nil {
		t.Fatal("parse original investigator cookie", err)
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal("bind original investigator cookie custody", err)
	}
	reader, err := features.AuditInvestigation(credential)
	if err != nil {
		t.Fatal("resolve real authenticated AuditSearch consumer", err)
	}
	unique, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal("generate isolated indexed fixture namespace", err)
	}
	prefix := string(unique)
	userA, userB := prefix+"-user-a", prefix+"-user-b"
	actorA, actorB := prefix+"-actor-a", prefix+"-actor-b"
	policy.mu.Lock()
	policy.actor = actor.user
	policy.predicates = map[[2]string]bool{
		{"audit_search_actor", actorA}: true, {"audit_search_actor", actorB}: true,
		{"audit_search_subject", userA}: true, {"audit_search_subject", userB}: true,
		{"audit_search_resource", userA}: true, {"audit_search_resource", userB}: true,
	}
	policy.mu.Unlock()
	sink, err := auditpg.New(f.pool.Raw(), auditpg.Config{})
	if err != nil {
		t.Fatal("construct migrated audit search fixture writer", err)
	}
	redactor, err := audit.NewRedactor(audit.RedactionRules{AllowedAttributes: []string{"retention.class", "sample"}, AllowedChanges: []string{"sample"}})
	if err != nil {
		t.Fatal("construct explicit search fixture persistence redactor", err)
	}
	from := time.Now().UTC().Truncate(time.Microsecond).Add(-time.Hour)
	var records []audit.Record
	seed := func(tenant identity.TenantID, event, eventActor, subjectType, subject string, minute int) audit.Record {
		t.Helper()
		id := prefix + "-record-" + strconv.Itoa(len(records))
		recordedAt := from.Add(time.Duration(minute) * time.Minute)
		builder, err := audit.NewBuilder(audit.BuilderConfig{
			Clock: func() time.Time { return recordedAt }, IDGenerator: func() (string, error) { return id, nil },
		})
		if err != nil {
			t.Fatal("construct controlled search chronology", err)
		}
		record, err := builder.Build(audit.RecordInput{
			OccurredAt: from.Add(-time.Duration(minute) * time.Minute), Action: event, Outcome: audit.OutcomeSucceeded,
			Actor:   audit.ActorInput{Kind: audit.ActorHuman, ID: eventActor},
			Subject: audit.SubjectInput{Type: subjectType, ID: subject}, Context: audit.ContextInput{TenantID: string(tenant)},
			Description: prefix + "-private-description", Changes: audit.ChangeSetInput{After: map[string]string{"sample": prefix + "-private-change"}},
			Attributes: map[string]string{"retention.class": "protected", "sample": prefix + "-private-attribute"},
		})
		if err != nil {
			t.Fatal("build exact indexed search fixture", err)
		}
		record, err = redactor.Redact(ctx, record)
		if err != nil {
			t.Fatal("redact search fixture before persistence", err)
		}
		if _, err := sink.Append(ctx, record); err != nil {
			t.Fatal("persist canonical indexed search fixture", err)
		}
		records = append(records, record)
		return record
	}
	want := []audit.Record{
		seed(otpTenant, "identity.session.create", actorA, "user", userA, 1),
		seed(otpTenant, "identity.session.create", actorB, "user", userB, 2),
		seed(otpTenant, "identity.session.create", actorB, "user", userA, 4),
	}
	account := seed(otpTenant, "identity.session.create", actorA, "account", userA, 3)
	foreign := seed("audit-search-foreign-tenant", "identity.session.create", actorA, "user", userA, 5)
	hidden := seed(otpTenant, "identity.user.ban", actorA, "user", userA, 6)
	wrongActor := seed(otpTenant, "identity.session.create", prefix+"-other-actor", "user", userA, 7)
	wrongSubject := seed(otpTenant, "identity.session.create", actorA, "user", prefix+"-other-user", 8)
	request := reference.AuditSearchRequest{
		TenantID: otpTenant, From: from, To: from.Add(10 * time.Minute), Limit: 1,
		Predicates: reference.AuditIndexedPredicates{
			EventTypes: []string{"identity.session.create"}, ActorIDs: []identity.ActorID{identity.ActorID(actorB), identity.ActorID(actorA)},
			SubjectIDs: []identity.UserID{identity.UserID(userB), identity.UserID(userA)}, ResourceIDs: []string{userB, userA},
		},
		Projection: reference.AuditProjectionSpec{Fields: []reference.AuditFieldName{reference.AuditResourceID, reference.AuditActorID, reference.AuditSubjectID}},
	}
	var successfulCounts []int
	search := func(req reference.AuditSearchRequest) reference.AuditSearchResult {
		t.Helper()
		result, err := reader.AuditSearch(ctx, req)
		if err != nil || len(result.Records) > int(req.Limit) || len(result.NextCursor) > 1024 || result.QueryDigest == ([32]byte{}) {
			t.Fatal("AuditSearch failed its bounded authenticated query and digest contract", err)
		}
		successfulCounts = append(successfulCounts, len(result.Records))
		return result
	}
	page := search(request)
	if page.NextCursor == "" {
		t.Fatal("exact native search did not return a continuation for its three matching user records")
	}
	queryDigest, originalCursor := page.QueryDigest, page.NextCursor
	policy.mu.Lock()
	policy.subjectVisibleAt = policy.firstDecisionTime.Add(time.Nanosecond)
	policy.mu.Unlock()
	late := seed(otpTenant, "identity.session.create", actorA, "user", userB, 9)
	got := slices.Clone(page.Records)
	cursors := []string{originalCursor}
	for page.NextCursor != "" {
		if len(cursors) > 16 {
			t.Fatal("bounded exact search traversal did not terminate")
		}
		request.Cursor = page.NextCursor
		page = search(request)
		if page.QueryDigest != queryDigest {
			t.Fatal("normalized search digest changed across a continuation")
		}
		got = append(got, page.Records...)
		if page.NextCursor != "" {
			if slices.Contains(cursors, page.NextCursor) {
				t.Fatal("search continuation failed to advance its committed snapshot")
			}
			cursors = append(cursors, page.NextCursor)
		}
	}
	if len(got) != len(want) {
		t.Fatal("OR-within and AND-across exact predicates lost a match or included account, foreign, hidden, mismatched or later-committed records")
	}
	for i, projection := range got {
		target := want[i]
		if projection.RecordID != identity.AuditID(target.ID()) || projection.TenantID != otpTenant || projection.EventType != target.Action() || !projection.OccurredAt.Equal(target.OccurredAt()) {
			t.Fatal("native search did not preserve stable recording-time order and exact record identity")
		}
		if len(projection.Fields) != 3 || projection.Fields[0].Name != reference.AuditResourceID || projection.Fields[1].Name != reference.AuditActorID || projection.Fields[2].Name != reference.AuditSubjectID {
			t.Fatal("native search lost requested field order or returned unrequested fields")
		}
		if !projection.Fields[0].Redacted || projection.Fields[0].Value != (identity.AttributeScalar{}) ||
			projection.Fields[1].Redacted || projection.Fields[1].Value != (identity.AttributeScalar{Kind: identity.AttributeString, String: target.Actor().ID()}) ||
			!projection.Fields[2].Redacted || projection.Fields[2].Value != (identity.AttributeScalar{}) {
			t.Fatal("search did not preserve original subject redaction and require both subject/resource grants for user targets")
		}
	}
	encoded, err := json.Marshal(got)
	if err != nil {
		t.Fatal("encode bounded typed search result", err)
	}
	for _, value := range []string{account.ID(), foreign.ID(), hidden.ID(), wrongActor.ID(), wrongSubject.ID(), late.ID(), userA, userB, prefix + "-private-", cookies[0].Value, csrf} {
		if strings.Contains(string(encoded), value) {
			t.Fatal("search disclosed an excluded record, hidden identifier, raw event payload or credential")
		}
	}
	request.Cursor = ""
	reordered := request
	reordered.Predicates.ActorIDs = []identity.ActorID{identity.ActorID(actorA), identity.ActorID(actorB)}
	reordered.Predicates.SubjectIDs = []identity.UserID{identity.UserID(userA), identity.UserID(userB)}
	reordered.Predicates.ResourceIDs = []string{userA, userB}
	if search(reordered).QueryDigest != queryDigest {
		t.Fatal("normalized exact set reordering changed the query digest")
	}
	reordered.Cursor = originalCursor
	if continued := search(reordered); continued.QueryDigest != queryDigest || len(continued.Records) != 1 || continued.Records[0].RecordID != identity.AuditID(want[1].ID()) {
		t.Fatal("reordered exact sets did not retain the original cursor's query and committed snapshot")
	}
	invalidCursor := func(req reference.AuditSearchRequest) {
		t.Helper()
		result, err := reader.AuditSearch(ctx, req)
		var invalid identity.InvalidInputError
		if !errors.As(err, &invalid) || len(result.Records) != 0 || result.NextCursor != "" || result.QueryDigest != ([32]byte{}) {
			t.Fatal("search accepted a cursor bound to another query, projection or operation", err)
		}
	}
	changed := request
	changed.Cursor = originalCursor
	changed.Predicates.ActorIDs = []identity.ActorID{identity.ActorID(actorA)}
	invalidCursor(changed)
	changed.Cursor = ""
	if search(changed).QueryDigest == queryDigest {
		t.Fatal("changed exact predicates retained the original normalized query digest")
	}
	changed = request
	changed.Cursor = originalCursor
	changed.Projection.Fields = []reference.AuditFieldName{reference.AuditActorID}
	invalidCursor(changed)
	changed.Cursor = ""
	if search(changed).QueryDigest == queryDigest {
		t.Fatal("changed requested projection retained the old query digest")
	}
	listRequest := reference.AuditListRequest{TenantID: otpTenant, From: request.From, To: request.To, Limit: request.Limit}
	list, err := reader.AuditList(ctx, listRequest)
	if err != nil || list.NextCursor == "" {
		t.Fatal("construct a genuine differently scoped native list cursor", err)
	}
	listCursor := list.NextCursor
	changed = request
	changed.Cursor = listCursor
	invalidCursor(changed)
	listRequest.Cursor = originalCursor
	list, err = reader.AuditList(ctx, listRequest)
	var invalid identity.InvalidInputError
	if !errors.As(err, &invalid) || len(list.Records) != 0 || list.NextCursor != "" {
		t.Fatal("native list accepted a search-operation continuation", err)
	}
	policy.mu.Lock()
	policy.subjectVisibleAt = time.Time{}
	policy.mu.Unlock()
	resourceOnly := request
	resourceOnly.Limit = 20
	resourceOnly.Predicates = reference.AuditIndexedPredicates{ActorIDs: []identity.ActorID{identity.ActorID(actorA)}, ResourceIDs: []string{userA}}
	resourceOnly.Projection.Fields = []reference.AuditFieldName{reference.AuditResourceID}
	resourcePage := search(resourceOnly)
	if resourcePage.NextCursor != "" || len(resourcePage.Records) != 2 {
		t.Fatal("resource-only search lost the user/account same-byte targets or disclosed a denied event class")
	}
	for _, projection := range resourcePage.Records {
		if len(projection.Fields) != 1 || projection.Fields[0].Name != reference.AuditResourceID {
			t.Fatal("resource-only projection returned an unrequested identifier")
		}
		field := projection.Fields[0]
		switch projection.RecordID {
		case identity.AuditID(account.ID()):
			if field.Redacted || field.Value != (identity.AttributeScalar{Kind: identity.AttributeString, String: userA}) {
				t.Fatal("an account target incorrectly required a user-subject output grant")
			}
		case identity.AuditID(want[0].ID()):
			if !field.Redacted || field.Value != (identity.AttributeScalar{}) {
				t.Fatal("a user target leaked through its separately granted resource field")
			}
		default:
			t.Fatal("resource-only exact search returned an unrelated or denied event")
		}
	}
	deniedSearch := func(req reference.AuditSearchRequest) {
		t.Helper()
		result, err := reader.AuditSearch(ctx, req)
		var forbidden identity.ForbiddenError
		if !errors.As(err, &forbidden) || len(result.Records) != 0 || result.NextCursor != "" || result.QueryDigest != ([32]byte{}) {
			t.Fatal("search disclosed query authority or accessed native storage before every exact predicate was granted", err)
		}
	}
	readerRole := pgx.Identifier{pools.roles.Reader}.Sanitize()
	if _, err := f.pool.Raw().Exec(ctx, "REVOKE USAGE ON SCHEMA audit FROM "+readerRole); err != nil {
		t.Fatal("make native audit reads unavailable for exact-predicate preauthorization witness", err)
	}
	// Restore before any fatal assertion so this witness cannot poison the shared fixture.
	var denialFailures []string
	for _, family := range []string{"event", "actor", "subject", "resource"} {
		mixed := request
		switch family {
		case "event":
			mixed.Predicates.EventTypes = []string{"identity.session.create", "identity.user.ban"}
		case "actor":
			mixed.Predicates.ActorIDs = []identity.ActorID{identity.ActorID(actorA), identity.ActorID(prefix + "-foreign-actor")}
		case "subject":
			mixed.Predicates.SubjectIDs = []identity.UserID{identity.UserID(userA), identity.UserID(prefix + "-foreign-user")}
		case "resource":
			mixed.Predicates.ResourceIDs = []string{userA, prefix + "-foreign-resource"}
		}
		result, err := reader.AuditSearch(ctx, mixed)
		var forbidden identity.ForbiddenError
		if !errors.As(err, &forbidden) || len(result.Records) != 0 || result.NextCursor != "" || result.QueryDigest != ([32]byte{}) {
			denialFailures = append(denialFailures, family)
		}
	}
	if _, err := f.pool.Raw().Exec(ctx, "GRANT USAGE ON SCHEMA audit TO "+readerRole); err != nil {
		t.Fatal("restore isolated native audit reader schema privilege", err)
	}
	if len(denialFailures) != 0 {
		t.Fatal("mixed allowed/foreign exact selections were not denied before unavailable native storage", denialFailures)
	}
	policy.mu.Lock()
	policy.predicates[[2]string{"audit_search_actor", actorA}] = false
	policy.mu.Unlock()
	changed = request
	changed.Cursor = originalCursor
	deniedSearch(changed)
	policy.mu.Lock()
	policy.predicates[[2]string{"audit_search_actor", actorA}] = true
	observed := slices.Clone(policy.observed)
	policy.mu.Unlock()
	seen := make(map[[2]string]bool)
	for _, resource := range observed {
		seen[[2]string{string(resource.Type), string(resource.ID)}] = true
		if resource.Type == "audit_field" && !reflect.DeepEqual(resource.Attributes, authorization.Attributes{
			"identity.audit.event-type": authorization.StringValue("identity.session.create"),
		}) {
			t.Fatal("search authorized a projected identifier without its exact permitted event class")
		}
	}
	for _, boundary := range [][2]string{
		{"audit_investigation", string(otpTenant)}, {"audit_event", "identity.session.create"}, {"audit_event", "identity.user.ban"},
		{"audit_search_actor", actorA}, {"audit_search_actor", actorB}, {"audit_search_subject", userA}, {"audit_search_subject", userB},
		{"audit_search_resource", userA}, {"audit_search_resource", userB}, {"audit_field", "actor.id"}, {"audit_field", "subject.id"}, {"audit_field", "resource.id"},
	} {
		if !seen[boundary] {
			t.Fatal("native search omitted an independent exact tenant, event, predicate or projected-field grant", boundary)
		}
	}
	excluded := []string{userA, userB, actorA, actorB, "identity.session.create", "identity.user.ban", prefix + "-foreign-", prefix + "-private-", cookies[0].Value, csrf, originalCursor, listCursor, request.From.Format(time.RFC3339Nano), request.To.Format(time.RFC3339Nano)}
	excluded = append(excluded, cursors...)
	for _, record := range records {
		excluded = append(excluded, record.ID())
	}
	assertReferenceAuditSearchAccessRecords(t, ctx, f, actor.user, successfulCounts, excluded)

	appendFunction := `audit.append_record(text,timestamptz,timestamptz,text,smallint,text,text,text,text,smallint,text,bytea,bytea)`
	writerRole := pgx.Identifier{pools.roles.Writer}.Sanitize()
	if _, err := f.pool.Raw().Exec(ctx, "REVOKE EXECUTE ON FUNCTION "+appendFunction+" FROM "+writerRole); err != nil {
		t.Fatal("make the isolated protected audit writer unavailable", err)
	}
	result, readErr := reader.AuditSearch(ctx, request)
	if _, err := f.pool.Raw().Exec(ctx, "GRANT EXECUTE ON FUNCTION "+appendFunction+" TO "+writerRole); err != nil {
		t.Fatal("restore the isolated protected audit writer", err)
	}
	if readErr == nil || result.Records != nil || result.NextCursor != "" || result.QueryDigest != ([32]byte{}) {
		t.Fatal("a failed protected append disclosed a search page, cursor or digest")
	}
	assertReferenceAuditSearchAccessRecords(t, ctx, f, actor.user, successfulCounts, excluded)
	if err := workers.ReconcileAuditInvestigation(ctx); err != nil {
		t.Fatal("reconcile the retained access event without repeating the search", err)
	}
	successfulCounts = append(successfulCounts, int(request.Limit))
	assertReferenceAuditSearchAccessRecords(t, ctx, f, actor.user, successfulCounts, excluded)
}

func assertReferenceAuditSearchAccessRecords(t *testing.T, ctx context.Context, f liveStores, actor identity.UserID, successfulCounts []int, excluded []string) {
	t.Helper()
	rows, err := f.pool.Raw().Query(ctx, `SELECT canonical_record FROM audit.records WHERE tenant_id=$1 AND actor_id=$2 AND action='identity.audit.search' ORDER BY recorded_at, record_id`, otpTenant, string(actor))
	if err != nil {
		t.Fatal("read independently committed protected search access records", err)
	}
	defer rows.Close()
	var counts []int
	seen := make(map[string]bool)
	for rows.Next() {
		var canonical []byte
		if err := rows.Scan(&canonical); err != nil {
			t.Fatal("read canonical protected search access event", err)
		}
		record, err := audit.ParseCanonicalJSON(canonical, audit.DefaultLimits())
		if err != nil || record.Actor().ID() != string(actor) || record.Context().TenantID() != string(otpTenant) || record.Action() != "identity.audit.search" || record.Subject().Type() != "audit_investigation" || record.Subject().ID() == "" || seen[record.Subject().ID()] || record.ReasonCode() != "reviewed" {
			t.Fatal("search access event lost investigator, exact operation, reason or fresh protected investigation identity")
		}
		seen[record.Subject().ID()] = true
		attributes := record.Attributes()
		digest, digestErr := hex.DecodeString(attributes["query_projection_digest"])
		count, countErr := strconv.Atoi(attributes["result_count"])
		size, sizeErr := strconv.Atoi(attributes["result_bytes"])
		if len(attributes) != 4 || attributes["retention.class"] != "protected" || digestErr != nil || len(digest) != 32 || countErr != nil || count < 0 || count > 20 || sizeErr != nil || size < 0 || size > 1<<20 {
			t.Fatal("protected search access event retained non-allowlisted metadata or lost its bounded digest/counters")
		}
		if record.Outcome() == audit.OutcomeSucceeded {
			if size == 0 {
				t.Fatal("successful search access event omitted its encoded result size")
			}
			counts = append(counts, count)
		}
		for _, value := range excluded {
			if value != "" && strings.Contains(string(canonical), value) {
				t.Fatal("committed search access event retained raw predicates, target payload, cursor or credentials")
			}
		}
	}
	want := slices.Clone(successfulCounts)
	slices.Sort(counts)
	slices.Sort(want)
	if rows.Err() != nil || !slices.Equal(counts, want) {
		t.Fatal("search disclosed a successful page without exactly one committed protected access event carrying its result count")
	}
}
