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

func TestReferencePostgresAuthenticatedAuditList(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, auditList: true,
	}, true)
}

type referenceAuditListPolicy struct {
	mu                sync.Mutex
	actors            map[identity.UserID]bool
	observed          []authorization.Resource
	firstDecisionTime time.Time
	subjectVisibleAt  time.Time
}

func (p *referenceAuditListPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	decision := authorization.Decision{Outcome: authorization.Deny, Revision: 9}
	if err := ctx.Err(); err != nil {
		return decision, err
	}
	r := c.Request
	if c.PolicyRevision != 9 || r.Tenant != otpTenant || r.Subject.Kind != authorization.SubjectUser ||
		!p.actors[identity.UserID(r.Subject.ID)] || r.Action != "identity.audit.list" {
		return decision, nil
	}
	p.observed = append(p.observed, r.Resource)
	allowed := false
	switch r.Resource.Type {
	case "audit_investigation":
		allowed = r.Resource.ID == authorization.ResourceID(otpTenant)
		if allowed && p.firstDecisionTime.IsZero() {
			p.firstDecisionTime = r.Environment.Time
		}
	case "audit_event":
		allowed = r.Resource.ID == "identity.session.create"
	case "audit_field":
		allowed = reflect.DeepEqual(r.Resource.Attributes, authorization.Attributes{"identity.audit.event-type": authorization.StringValue("identity.session.create")}) &&
			(r.Resource.ID == "actor.id" || r.Resource.ID == "subject.id" && !p.subjectVisibleAt.IsZero() && !r.Environment.Time.Before(p.subjectVisibleAt))
	}
	if allowed {
		decision.Outcome = authorization.Allow
	}
	return decision, nil
}

func proveReferenceAuditList(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, pools *referenceAuditGetPolicy, policy *referenceAuditListPolicy, client *http.Client, base, origin string, messages <-chan string) {
	t.Helper()
	if pools == nil || policy == nil {
		t.Fatal("audit list requires the selected restricted native audit pools and investigation policy")
	}
	grants, err := auditpg.PrivilegeSQL(pools.roles)
	if err != nil {
		t.Fatal("resolve native isolated audit list grants", err)
	}
	if _, err := f.pool.Raw().Exec(ctx, grants); err != nil {
		t.Fatal("grant migrated reader and append-only writer privileges for audit list", err)
	}
	snapshotGrants, err := auditpg.CommittedQueryPrivilegeSQL(pools.roles)
	if err != nil {
		t.Fatal("resolve restricted native query snapshot grants", err)
	}
	if _, err := f.pool.Raw().Exec(ctx, snapshotGrants); err != nil {
		t.Fatal("grant selected audit reader the migrated snapshot functions", err)
	}
	assertReferenceAuditGetPrivileges(t, ctx, pools)
	transport := *client
	transport.Jar = nil
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal("resolve real investigator session reader", err)
	}
	investigator := func(profile string) (reference.AuditInvestigator, identity.UserID, []*http.Cookie, string) {
		t.Helper()
		cookies, csrf := referenceImpersonationAdmin(t, ctx, &transport, base, origin, features, workers, messages, profile)
		actor := organizationHumanFromSession(t, ctx, sessions, cookies, csrf)
		if len(cookies) != 1 || cookies[0] == nil || !cookies[0].HttpOnly {
			t.Fatal("audit list requires one genuine ordinary session cookie")
		}
		token, err := session.ParseToken(cookies[0].Value)
		if err != nil {
			t.Fatal("parse real audit list investigator cookie", err)
		}
		credential, err := session.NewCredential(session.CredentialCookie, token)
		if err != nil {
			t.Fatal("bind original audit list cookie custody", err)
		}
		reader, err := features.AuditInvestigation(credential)
		if err != nil {
			t.Fatal("resolve authenticated audit list consumer", err)
		}
		policy.mu.Lock()
		if policy.actors == nil {
			policy.actors = make(map[identity.UserID]bool)
		}
		policy.actors[actor.user] = true
		policy.mu.Unlock()
		return reader, actor.user, cookies, csrf
	}
	reader, actor, cookies, csrf := investigator("audit-list-investigator")
	otherReader, _, _, _ := investigator("audit-list-other-investigator")
	sink, err := auditpg.New(f.pool.Raw(), auditpg.Config{})
	if err != nil {
		t.Fatal("construct migrated audit list fixture writer", err)
	}
	redactor, err := audit.NewRedactor(audit.RedactionRules{AllowedAttributes: []string{"retention.class", "sample"}, AllowedChanges: []string{"sample"}})
	if err != nil {
		t.Fatal("construct explicit audit list fixture persistence redactor", err)
	}
	from := time.Now().UTC().Truncate(time.Microsecond).Add(-time.Hour)
	fixtureID, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal("generate isolated chronology fixture identity", err)
	}
	sequence := 100
	makeRecord := func(tenant identity.TenantID, event string, recordedAt time.Time) audit.Record {
		t.Helper()
		sequence--
		id := string(fixtureID) + "-" + strconv.Itoa(sequence)
		builder, err := audit.NewBuilder(audit.BuilderConfig{
			Clock: func() time.Time { return recordedAt }, IDGenerator: func() (string, error) { return id, nil },
		})
		if err != nil {
			t.Fatal("construct controlled recorded-time audit builder", err)
		}
		record, err := builder.Build(audit.RecordInput{
			OccurredAt: from.Add(30 * time.Minute).Add(-recordedAt.Sub(from)),
			Action:     event, Outcome: audit.OutcomeSucceeded,
			Actor:   audit.ActorInput{Kind: audit.ActorHuman, ID: "audit-list-event-actor"},
			Subject: audit.SubjectInput{Type: "user", ID: "audit-list-hidden-subject"},
			Context: audit.ContextInput{TenantID: string(tenant)}, Description: "audit-list-private-description",
			Changes:    audit.ChangeSetInput{After: map[string]string{"sample": "audit-list-private-change"}},
			Attributes: map[string]string{"retention.class": "protected", "sample": "audit-list-private-attribute"},
		})
		if err != nil {
			t.Fatal("build exact chronology fixture", err)
		}
		record, err = redactor.Redact(ctx, record)
		if err != nil {
			t.Fatal("redact chronology fixture before persistence", err)
		}
		return record
	}
	seed := func(tenant identity.TenantID, event string, recordedAt time.Time) audit.Record {
		t.Helper()
		record := makeRecord(tenant, event, recordedAt)
		if _, err := sink.Append(ctx, record); err != nil {
			t.Fatal("persist exact chronology fixture", err)
		}
		return record
	}
	last := seed(otpTenant, "identity.session.create", from.Add(4*time.Minute))
	tieA := seed(otpTenant, "identity.session.create", from.Add(2*time.Minute))
	first := seed(otpTenant, "identity.session.create", from.Add(time.Minute))
	hidden := seed(otpTenant, "identity.user.ban", from.Add(90*time.Second))
	tieB := seed(otpTenant, "identity.session.create", from.Add(2*time.Minute))
	foreign := seed("audit-list-foreign-tenant", "identity.session.create", from.Add(150*time.Second))
	third := seed(otpTenant, "identity.session.create", from.Add(3*time.Minute))
	beforeRange := seed(otpTenant, "identity.session.create", from.Add(-time.Minute))
	inFlight := makeRecord(otpTenant, "identity.session.create", from.Add(195*time.Second))
	tx, err := f.pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal("begin isolated in-flight audit append", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	stager, err := auditpg.NewTx(tx, auditpg.Config{})
	if err != nil {
		t.Fatal("construct native staged audit writer", err)
	}
	if _, err := stager.Stage(ctx, []audit.Record{inFlight}); err != nil {
		t.Fatal("stage an earlier acceptance sequence without committing it", err)
	}
	afterRange := seed(otpTenant, "identity.session.create", from.Add(6*time.Minute))
	want := []audit.Record{last, tieA, first, tieB, third}
	slices.SortFunc(want, func(a, b audit.Record) int {
		if order := a.RecordedAt().Compare(b.RecordedAt()); order != 0 {
			return order
		}
		return strings.Compare(a.ID(), b.ID())
	})
	accessCount := func() int {
		t.Helper()
		var count int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM audit.records WHERE tenant_id=$1 AND actor_id=$2 AND action='identity.audit.list'`, otpTenant, string(actor)).Scan(&count); err != nil {
			t.Fatal("read independently committed audit list access count", err)
		}
		return count
	}
	request := reference.AuditListRequest{TenantID: otpTenant, From: from, To: from.Add(5 * time.Minute), Limit: 2}
	before := accessCount()
	page, err := reader.AuditList(ctx, request)
	if err != nil || len(page.Records) > int(request.Limit) || page.NextCursor == "" || len(page.NextCursor) > 1024 {
		t.Fatal("AuditList did not return a bounded first page and stable continuation", err)
	}
	if accessCount() != before+1 {
		t.Fatal("AuditList disclosed its first page without exactly one acknowledged protected access event")
	}
	policy.mu.Lock()
	policy.subjectVisibleAt = policy.firstDecisionTime.Add(time.Nanosecond)
	policy.mu.Unlock()
	originalCursor := page.NextCursor
	if err := tx.Commit(ctx); err != nil {
		t.Fatal("acknowledge earlier staged row only after the first page", err)
	}
	late := seed(otpTenant, "identity.session.create", from.Add(210*time.Second))
	got := append([]reference.AuditProjection(nil), page.Records...)
	cursors := []string{originalCursor}
	pageCounts := []int{len(page.Records)}
	for page.NextCursor != "" {
		if len(pageCounts) >= 16 {
			t.Fatal("bounded chronology did not terminate")
		}
		request.Cursor = page.NextCursor
		page, err = reader.AuditList(ctx, request)
		if err != nil || len(page.Records) > int(request.Limit) || len(page.NextCursor) > 1024 {
			t.Fatal("AuditList lost its original bounded snapshot while continuing", err)
		}
		pageCounts = append(pageCounts, len(page.Records))
		if accessCount() != before+len(pageCounts) {
			t.Fatal("AuditList did not acknowledge exactly one access event per completed page")
		}
		got = append(got, page.Records...)
		if page.NextCursor != "" {
			if slices.Contains(cursors, page.NextCursor) {
				t.Fatal("AuditList reused a continuation without advancing its snapshot")
			}
			cursors = append(cursors, page.NextCursor)
		}
	}
	if slices.ContainsFunc(got, func(record reference.AuditProjection) bool { return string(record.RecordID) == inFlight.ID() }) {
		t.Fatal("an in-flight row with an earlier acceptance sequence entered the traversal after it committed")
	}
	if len(got) != len(want) {
		t.Fatal("concatenated pages included a hidden, foreign, out-of-range or post-snapshot commit, or omitted an allowed record")
	}
	for i, projection := range got {
		target := want[i]
		if projection.RecordID != identity.AuditID(target.ID()) || projection.TenantID != otpTenant || projection.EventType != target.Action() || !projection.OccurredAt.Equal(target.OccurredAt()) {
			t.Fatal("concatenated audit list did not follow RecordedAt then record ID, independent of occurrence and insertion order")
		}
		if len(projection.Fields) != 2 {
			t.Fatal("AuditList returned fields beyond the fixed safe projection")
		}
		fields := make(map[reference.AuditFieldName]reference.AuditProjectedField, 2)
		for _, field := range projection.Fields {
			fields[field.Name] = field
		}
		visible, visibleOK := fields[reference.AuditActorID]
		redacted, redactedOK := fields[reference.AuditSubjectID]
		if !visibleOK || !redactedOK || visible.Redacted || visible.Value != (identity.AttributeScalar{Kind: identity.AttributeString, String: target.Actor().ID()}) || !redacted.Redacted || redacted.Value != (identity.AttributeScalar{}) {
			t.Fatal("AuditList did not apply original event-class-specific field grants to every returned record")
		}
	}
	encoded, err := json.Marshal(got)
	if err != nil {
		t.Fatal("encode typed audit list projection", err)
	}
	excluded := []string{hidden.ID(), foreign.ID(), beforeRange.ID(), afterRange.ID(), inFlight.ID(), late.ID(), "audit-list-hidden-subject", "audit-list-private-", cookies[0].Value, csrf}
	for _, value := range excluded {
		if strings.Contains(string(encoded), value) {
			t.Fatal("AuditList disclosed excluded identity, raw event payload or credential")
		}
	}
	assertReferenceAuditListResources(t, policy)
	for _, record := range want {
		excluded = append(excluded, record.ID())
	}
	excluded = append(excluded, cursors...)
	excluded = append(excluded, "audit-list-event-actor", request.From.Format(time.RFC3339Nano), request.To.Format(time.RFC3339Nano))
	assertReferenceAuditListAccessRecords(t, ctx, f, actor, pageCounts, excluded)
	request.Cursor = originalCursor
	changedQuery := request
	changedQuery.To = changedQuery.To.Add(time.Second)
	if result, err := reader.AuditList(ctx, changedQuery); err == nil || len(result.Records) != 0 || result.NextCursor != "" {
		t.Fatal("AuditList accepted an old cursor for a different bounded query")
	}
	if result, err := otherReader.AuditList(ctx, request); err == nil || len(result.Records) != 0 || result.NextCursor != "" {
		t.Fatal("AuditList accepted another authenticated investigator's cursor")
	}
	policy.mu.Lock()
	policy.actors[actor] = false
	policy.mu.Unlock()
	request.Cursor = ""
	var denied identity.ForbiddenError
	if result, err := reader.AuditList(ctx, request); !errors.As(err, &denied) || len(result.Records) != 0 || result.NextCursor != "" {
		t.Fatal("AuditList disclosed a page or continuation after tenant-level permission was revoked")
	}
	policy.mu.Lock()
	policy.actors[actor] = true
	policy.mu.Unlock()
	appendFunction := `audit.append_record(text,timestamptz,timestamptz,text,smallint,text,text,text,text,smallint,text,bytea,bytea)`
	if _, err := f.pool.Raw().Exec(ctx, "REVOKE EXECUTE ON FUNCTION "+appendFunction+" FROM "+pgx.Identifier{pools.roles.Writer}.Sanitize()); err != nil {
		t.Fatal("inject isolated audit list writer failure", err)
	}
	beforeFailure := accessCount()
	result, readErr := reader.AuditList(ctx, request)
	if _, err := f.pool.Raw().Exec(ctx, "GRANT EXECUTE ON FUNCTION "+appendFunction+" TO "+pgx.Identifier{pools.roles.Writer}.Sanitize()); err != nil {
		t.Fatal("restore isolated audit list writer privilege", err)
	}
	if readErr == nil || len(result.Records) != 0 || result.NextCursor != "" || accessCount() != beforeFailure {
		t.Fatal("failed audit access append returned a list projection, continuation or committed access event")
	}
	if err := workers.ReconcileAuditInvestigation(ctx); err != nil || accessCount() != beforeFailure+1 {
		t.Fatal("audit list access failure did not retain and reconcile exactly one protected event", err)
	}
	// This now-permitted field stays hidden across the old traversal above,
	// while the same investigator's new traversal may disclose it.
	newPage, err := reader.AuditList(ctx, request)
	if err != nil || len(newPage.Records) == 0 || len(newPage.Records[0].Fields) != 2 || newPage.Records[0].Fields[1].Redacted {
		t.Fatal("new traversal did not apply the scheduled field grant", err)
	}
}

func assertReferenceAuditListResources(t *testing.T, policy *referenceAuditListPolicy) {
	t.Helper()
	policy.mu.Lock()
	observed := append([]authorization.Resource(nil), policy.observed...)
	policy.mu.Unlock()
	if len(observed) == 0 || observed[0].Type != "audit_investigation" || observed[0].ID != authorization.ResourceID(otpTenant) {
		t.Fatal("AuditList did not authorize the exact tenant investigation before reading records")
	}
	seen := make(map[[2]string]bool)
	for _, resource := range observed {
		seen[[2]string{string(resource.Type), string(resource.ID)}] = true
		if resource.Type == "audit_field" && !reflect.DeepEqual(resource.Attributes,
			authorization.Attributes{"identity.audit.event-type": authorization.StringValue("identity.session.create")}) {
			t.Fatal("AuditList authorized an identifier without its original event class")
		}
	}
	for _, boundary := range [][2]string{{"audit_event", "identity.session.create"}, {"audit_event", "identity.user.ban"}, {"audit_field", "actor.id"}, {"audit_field", "subject.id"}} {
		if !seen[boundary] {
			t.Fatal("AuditList omitted an event class or independent identifier field authorization")
		}
	}
}

func assertReferenceAuditListAccessRecords(t *testing.T, ctx context.Context, f liveStores, actor identity.UserID, pageCounts []int, excluded []string) {
	t.Helper()
	rows, err := f.pool.Raw().Query(ctx, `SELECT canonical_record FROM audit.records WHERE tenant_id=$1 AND actor_id=$2 AND action='identity.audit.list' ORDER BY recorded_at, record_id`, otpTenant, string(actor))
	if err != nil {
		t.Fatal("read durable per-page audit list access evidence", err)
	}
	defer rows.Close()
	seen := make(map[string]bool)
	counts := make([]int, 0, len(pageCounts))
	for rows.Next() {
		var canonical []byte
		if err := rows.Scan(&canonical); err != nil {
			t.Fatal("read bounded audit list access record", err)
		}
		record, err := audit.ParseCanonicalJSON(canonical, audit.DefaultLimits())
		if err != nil || record.Actor().ID() != string(actor) || record.Context().TenantID() != string(otpTenant) || record.Action() != "identity.audit.list" || record.Outcome() != audit.OutcomeSucceeded || record.Subject().Type() != "audit_investigation" || record.Subject().ID() == "" || seen[record.Subject().ID()] || record.ReasonCode() != "reviewed" {
			t.Fatal("audit list access event lost investigator, exact operation, reason or fresh investigation identity")
		}
		seen[record.Subject().ID()] = true
		attributes := record.Attributes()
		digest, digestErr := hex.DecodeString(attributes["query_projection_digest"])
		count, countErr := strconv.Atoi(attributes["result_count"])
		size, sizeErr := strconv.Atoi(attributes["result_bytes"])
		if len(attributes) != 4 || attributes["retention.class"] != "protected" || digestErr != nil || len(digest) != 32 || countErr != nil || count < 0 || count > 2 || sizeErr != nil || size <= 0 || size > 1<<20 {
			t.Fatal("audit list access event lost bounded result counters, projection digest or protected retention")
		}
		counts = append(counts, count)
		for _, value := range excluded {
			if value != "" && strings.Contains(string(canonical), value) {
				t.Fatal("audit list access event retained raw target identity, cursor, returned payload or credential")
			}
		}
	}
	wantCounts := slices.Clone(pageCounts)
	slices.Sort(counts)
	slices.Sort(wantCounts)
	if rows.Err() != nil || !slices.Equal(counts, wantCounts) {
		t.Fatal("protected audit list access records did not match exactly one record and result count per completed page")
	}
}
