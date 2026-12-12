//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestReferencePostgresAuthenticatedAuditGet(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, auditGet: true,
	}, true)
}

func TestReferencePostgresAuthenticatedAuditGetHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, auditGet: true, auditGetHTTP: true,
	}, true)
}

func TestReferencePostgresAuthenticatedAuditGetHTTPSWithRetention(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, auditGet: true, auditGetHTTP: true,
		auditRetentionPolicyAdmin: true, auditRetentionPolicyHTTP: true,
	}, true)
}

type referenceAuditGetPolicy struct {
	mu       sync.Mutex
	actor    identity.UserID
	records  map[identity.AuditID]bool
	observed []authorization.Resource
	roles    auditpg.RoleNames
	reader   *pgxpool.Pool
	writer   *pgxpool.Pool
	alerts   atomic.Uint32
}

func (p *referenceAuditGetPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	decision := authorization.Decision{Outcome: authorization.Deny, Revision: 9}
	if err := ctx.Err(); err != nil {
		return decision, err
	}
	r := c.Request
	if c.PolicyRevision != 9 || r.Tenant != otpTenant || r.Subject.Kind != authorization.SubjectUser ||
		r.Subject.ID != authorization.SubjectID(p.actor) || p.actor == "" || r.Action != "identity.audit.get" {
		return decision, nil
	}
	p.observed = append(p.observed, r.Resource)
	allowed := false
	switch r.Resource.Type {
	case "audit_record":
		allowed = p.records[identity.AuditID(r.Resource.ID)]
	case "audit_event":
		allowed = r.Resource.ID == "identity.session.create"
	case "audit_field":
		allowed = r.Resource.ID == "actor.id"
	}
	if allowed {
		decision.Outcome = authorization.Allow
	}
	return decision, nil
}

func configureReferenceAuditGet(t *testing.T, ctx context.Context, f liveStores, c *reference.StoreConfiguration, deps *reference.ReferenceDependencies) *referenceAuditGetPolicy {
	t.Helper()
	var unique [8]byte
	if _, err := rand.Read(unique[:]); err != nil {
		t.Fatal("generate isolated audit investigator roles")
	}
	prefix := "audit_get_" + hex.EncodeToString(unique[:])
	policy := &referenceAuditGetPolicy{roles: auditpg.RoleNames{
		Reader: prefix + "_reader", Writer: prefix + "_writer", Retention: prefix + "_retention",
	}}
	created := make([]string, 0, 3)
	t.Cleanup(func() {
		if policy.reader != nil {
			policy.reader.Close()
		}
		if policy.writer != nil {
			policy.writer.Close()
		}
		bounded, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		for _, role := range created {
			quoted := pgx.Identifier{role}.Sanitize()
			if _, err := f.pool.Raw().Exec(bounded, "DROP OWNED BY "+quoted+"; DROP ROLE "+quoted); err != nil {
				t.Error("release exact fixture-owned audit role")
			}
		}
	})
	for _, role := range []string{policy.roles.Reader, policy.roles.Writer, policy.roles.Retention} {
		if _, err := f.pool.Raw().Exec(ctx, "CREATE ROLE "+pgx.Identifier{role}.Sanitize()+" NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS"); err != nil {
			t.Fatal("create isolated audit investigator role")
		}
		created = append(created, role)
	}
	rolePool := func(role string) *pgxpool.Pool {
		t.Helper()
		config := f.pool.Raw().Config().Copy()
		config.MaxConns, config.MinConns = 2, 0
		priorAfterConnect := config.AfterConnect
		config.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
			if priorAfterConnect != nil {
				if err := priorAfterConnect(ctx, conn); err != nil {
					return err
				}
			}
			_, err := conn.Exec(ctx, "SET ROLE "+pgx.Identifier{role}.Sanitize())
			return err
		}
		pool, err := pgxpool.NewWithConfig(ctx, config)
		if err != nil {
			t.Fatal("construct borrowed least-privilege audit pool")
		}
		return pool
	}
	policy.reader, policy.writer = rolePool(policy.roles.Reader), rolePool(policy.roles.Writer)
	deps.AuditReader, deps.AuditWriter = policy.reader, policy.writer
	custody := t.TempDir()
	if err := os.Chmod(custody, 0700); err != nil {
		t.Fatal("restrict the fixture's audit custody directory", err)
	}
	c.AuditInvestigation = &reference.AuditInvestigationConfiguration{
		Authorization: policy, PolicyVersion: 9, MaximumDuration: 2 * time.Second,
		Reason: "reviewed", DigestKey: [32]byte{0x71}, CustodyDirectory: custody,
		Alerter: audit.AlertFunc(func(_ context.Context, alert audit.DeliveryAlert) error {
			if alert.Outcome != audit.AppendRejected {
				t.Error("an expected rejected append lost its bounded alert classification")
			}
			policy.alerts.Add(1)
			return nil
		}),
	}
	return policy
}

func proveReferenceAuditGet(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, c reference.StoreConfiguration, selected *referenceAuditGetPolicy, server *reference.Server, client *http.Client, base, origin string, messages <-chan string) {
	t.Helper()
	if selected == nil || c.AuditInvestigation == nil || c.Session == nil || c.PasswordSignin == nil || c.PasswordSignin.TOTP == nil {
		t.Fatal("audit get witness requires explicitly selected investigation and genuine password/TOTP authentication")
	}
	grants, err := auditpg.PrivilegeSQL(selected.roles)
	if err != nil {
		t.Fatal("resolve native isolated audit grants")
	}
	if _, err := f.pool.Raw().Exec(ctx, grants); err != nil {
		t.Fatal("grant migrated native reader and append-only writer privileges")
	}
	assertReferenceAuditGetPrivileges(t, ctx, selected)
	transport := *client
	transport.Jar = nil
	credential := func(cookies []*http.Cookie) session.Credential {
		t.Helper()
		if len(cookies) != 1 || cookies[0] == nil || !cookies[0].HttpOnly {
			t.Fatal("audit investigator requires one genuine ordinary session cookie")
		}
		token, err := session.ParseToken(cookies[0].Value)
		if err != nil {
			t.Fatal("parse genuine audit investigator session")
		}
		credential, err := session.NewCredential(session.CredentialCookie, token)
		if err != nil {
			t.Fatal("construct genuine audit investigator credential")
		}
		return credential
	}
	sink, err := auditpg.New(f.pool.Raw(), auditpg.Config{})
	if err != nil {
		t.Fatal("construct migrated audit fixture writer")
	}
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		t.Fatal("construct audit fixture builder")
	}
	redactor, err := audit.NewRedactor(audit.RedactionRules{AllowedAttributes: []string{"retention.class", "sample"}, AllowedChanges: []string{"sample"}})
	if err != nil {
		t.Fatal("construct explicit fixture persistence redaction boundary")
	}
	seed := func(tenant identity.TenantID, event string) audit.Record {
		t.Helper()
		record, err := builder.Build(audit.RecordInput{
			OccurredAt: time.Now().UTC().Truncate(time.Microsecond), Action: event, Outcome: audit.OutcomeSucceeded,
			Actor:   audit.ActorInput{Kind: audit.ActorHuman, ID: "audit-get-event-actor"},
			Subject: audit.SubjectInput{Type: "user", ID: "audit-get-hidden-subject"}, Context: audit.ContextInput{TenantID: string(tenant)},
			Description: "audit-get-private-description", Changes: audit.ChangeSetInput{After: map[string]string{"sample": "audit-get-private-change"}},
			Attributes: map[string]string{"retention.class": "protected", "sample": "audit-get-private-attribute"},
		})
		if err != nil {
			t.Fatal("build exact protected audit fixture")
		}
		record, err = redactor.Redact(ctx, record)
		if err != nil {
			t.Fatal("apply fixture persistence redaction")
		}
		if _, err := sink.Append(ctx, record); err != nil {
			t.Fatal("persist exact protected audit fixture")
		}
		return record
	}
	target := seed(otpTenant, "identity.session.create")
	neighbor := seed(otpTenant, "identity.session.create")
	foreign := seed("audit-get-foreign-tenant", "identity.session.create")
	deniedEvent := seed(otpTenant, "identity.user.ban")
	absent, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal("generate opaque absent audit identity")
	}
	selected.mu.Lock()
	selected.records = map[identity.AuditID]bool{
		identity.AuditID(target.ID()): true, identity.AuditID(foreign.ID()): true,
		identity.AuditID(deniedEvent.ID()): true, identity.AuditID(absent): true,
	}
	selected.mu.Unlock()
	const profile = "audit-get-investigator"
	admit := func(user identity.UserID) {
		selected.mu.Lock()
		selected.actor = user
		selected.mu.Unlock()
	}
	if c.HTTPAuditGet != nil && proveExternalReferenceAuditRead(t, ctx, features, workers, &transport, base, origin, messages,
		profile, time.Time{}, time.Time{}, []identity.AuditID{identity.AuditID(target.ID())}, admit) {
		return
	}
	cookies, csrf := referenceImpersonationAdmin(t, ctx, &transport, base, origin, features, workers, messages, profile)
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal("resolve genuine session reader")
	}
	actor := organizationHumanFromSession(t, ctx, sessions, cookies, csrf)
	admit(actor.user)
	reader, err := features.AuditInvestigation(credential(cookies))
	if err != nil {
		t.Fatal("resolve selected authenticated AuditGet consumer")
	}
	accessCount := func() int {
		t.Helper()
		var count int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM audit.records WHERE tenant_id=$1 AND actor_id=$2 AND action='identity.audit.get'`, otpTenant, string(actor.user)).Scan(&count); err != nil {
			t.Fatal("read independently committed protected access events")
		}
		return count
	}
	request := reference.AuditGetRequest{TenantID: otpTenant, RecordID: identity.AuditID(target.ID())}
	before := accessCount()
	result, err := reader.AuditGet(ctx, request)
	if err != nil || result.Record.RecordID != request.RecordID || result.Record.TenantID != otpTenant || result.Record.EventType != target.Action() || !result.Record.OccurredAt.Equal(target.OccurredAt()) {
		t.Fatal("AuditGet did not return precisely the requested tenant record")
	}
	if accessCount() != before+1 {
		t.Fatal("AuditGet disclosed data before acknowledging one durable access event")
	}
	if len(result.Record.Fields) != 2 {
		t.Fatal("AuditGet returned fields beyond its fixed projection")
	}
	fields := make(map[reference.AuditFieldName]reference.AuditProjectedField, 2)
	for _, field := range result.Record.Fields {
		fields[field.Name] = field
	}
	visible, visibleOK := fields["actor.id"]
	hidden, hiddenOK := fields["subject.id"]
	if !visibleOK || !hiddenOK || visible.Redacted || visible.Value != (identity.AttributeScalar{Kind: identity.AttributeString, String: target.Actor().ID()}) || !hidden.Redacted || hidden.Value != (identity.AttributeScalar{}) {
		t.Fatal("exact actor field grant did not preserve subject redaction")
	}
	wire, err := json.Marshal(result)
	if err != nil || strings.Contains(string(wire), "audit-get-hidden-subject") || strings.Contains(string(wire), "audit-get-private-") || strings.Contains(string(wire), neighbor.ID()) {
		t.Fatal("AuditGet disclosed a hidden identifier, event payload or neighboring record")
	}
	selected.mu.Lock()
	observed := append([]authorization.Resource(nil), selected.observed...)
	selected.mu.Unlock()
	wantResources := map[[2]string]bool{
		{"audit_record", target.ID()}: false, {"audit_event", target.Action()}: false,
		{"audit_field", "actor.id"}: false, {"audit_field", "subject.id"}: false,
	}
	for _, resource := range observed {
		key := [2]string{string(resource.Type), string(resource.ID)}
		if _, expected := wantResources[key]; !expected {
			t.Fatal("AuditGet authorized a resource other than the exact requested record, event or field")
		}
		wantResources[key] = true
	}
	for _, observed := range wantResources {
		if !observed {
			t.Fatal("AuditGet omitted an exact record, event or identifier authorization boundary")
		}
	}
	for _, denied := range []struct {
		name string
		id   identity.AuditID
	}{
		{"absent record", identity.AuditID(absent)}, {"foreign tenant record", identity.AuditID(foreign.ID())},
		{"denied event class", identity.AuditID(deniedEvent.ID())}, {"ungranted neighboring record", identity.AuditID(neighbor.ID())},
	} {
		got, err := reader.AuditGet(ctx, reference.AuditGetRequest{TenantID: otpTenant, RecordID: denied.id})
		var forbidden identity.ForbiddenError
		if !errors.As(err, &forbidden) || err.Error() != (identity.ForbiddenError{}).Error() || !reflect.DeepEqual(got.Record, reference.AuditProjection{}) {
			t.Fatal(denied.name, "did not return the same typed denial without a projection")
		}
	}
	assertReferenceAuditGetAccessRecords(t, ctx, f, actor.user, []string{target.ID(), neighbor.ID(), foreign.ID(), deniedEvent.ID(), string(absent), target.Actor().ID(), target.Subject().ID(), "audit-get-private-"})
	before = accessCount()
	appendFunction := `audit.append_record(text,timestamptz,timestamptz,text,smallint,text,text,text,text,smallint,text,bytea,bytea)`
	if _, err := f.pool.Raw().Exec(ctx, "REVOKE EXECUTE ON FUNCTION "+appendFunction+" FROM "+pgx.Identifier{selected.roles.Writer}.Sanitize()); err != nil {
		t.Fatal("inject isolated writer privilege failure")
	}
	got, err := reader.AuditGet(ctx, request)
	if err == nil || !reflect.DeepEqual(got.Record, reference.AuditProjection{}) || accessCount() != before {
		t.Fatal("failed access append returned a projection or committed an access event")
	}
	got, err = reader.AuditGet(ctx, reference.AuditGetRequest{TenantID: otpTenant, RecordID: identity.AuditID(absent)})
	var denied identity.ForbiddenError
	if !errors.As(err, &denied) || !reflect.DeepEqual(got.Record, reference.AuditProjection{}) || accessCount() != before {
		t.Fatal("writer failure changed the enumeration-safe denial or disclosed a projection")
	}
	status, err := workers.AuditInvestigationRecoveryStatus(ctx)
	if err != nil || status.PendingBatches != 2 || !status.ReconciliationRequired || selected.alerts.Load() != 1 {
		t.Fatal("protected reads and denials did not retain exact recovery work and raise a bounded alert", err)
	}
	if state := server.Readiness(ctx); state.Ready || !slices.Contains(state.Failures, "audit_reconciliation_required") {
		t.Fatal("readiness did not expose the selected audit recovery signal")
	}
	if _, err := f.pool.Raw().Exec(ctx, "GRANT EXECUTE ON FUNCTION "+appendFunction+" TO "+pgx.Identifier{selected.roles.Writer}.Sanitize()); err != nil {
		t.Fatal("restore isolated writer privilege after failure witness")
	}
	if err := workers.ReconcileAuditInvestigation(ctx); err != nil {
		t.Fatal("replay the exact retained access events through the original audit writer", err)
	}
	status, err = workers.AuditInvestigationRecoveryStatus(ctx)
	if err != nil || status.PendingBatches != 0 || status.ReconciliationRequired || accessCount() != before+2 {
		t.Fatal("reconciliation did not persist both events once and clear the operational signal", err)
	}
	if state := server.Readiness(ctx); !state.Ready {
		t.Fatal("readiness did not recover after all retained audit events were acknowledged")
	}
	if err := workers.ReconcileAuditInvestigation(ctx); err != nil || accessCount() != before+2 {
		t.Fatal("reconciliation replay duplicated an access event", err)
	}
	got, err = reader.AuditGet(ctx, request)
	if err != nil || got.Record.RecordID != request.RecordID || accessCount() != before+3 {
		t.Fatal("same authenticated consumer did not recover when durable access writing recovered")
	}
	if !strings.HasPrefix(base, "https://") {
		t.Fatal("audit get HTTP witness requires the genuine TLS server")
	}
	invoke := func(id string, suppliedCookies []*http.Cookie) (int, []byte) {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/v1/audit/get?recordID="+url.QueryEscape(id), nil)
		if err != nil {
			t.Fatal("construct bodyless audit point GET", err)
		}
		request.Header.Set("Origin", origin)
		for _, cookie := range suppliedCookies {
			request.AddCookie(cookie)
		}
		response, err := transport.Do(request)
		if err != nil {
			t.Fatal("audit point GET HTTPS transport unavailable", err)
		}
		data, readErr := io.ReadAll(io.LimitReader(response.Body, 8193))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(data) > 8192 || len(response.Header.Values("Set-Cookie")) != 0 || response.Header.Get("X-CSRF-Token") != "" {
			t.Fatal("audit point GET violated bounded credential-free response custody")
		}
		for _, private := range []string{cookies[0].Value, csrf, target.Subject().ID(), "audit-get-private-", neighbor.ID(), foreign.ID(), deniedEvent.ID(), string(absent)} {
			if private != "" && bytes.Contains(data, []byte(private)) {
				t.Fatal("audit point GET disclosed a credential, hidden identifier, payload or neighboring record")
			}
		}
		if c.HTTPAuditGet == nil {
			return response.StatusCode, data
		}
		if response.TLS == nil || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" || response.Header.Get("Content-Type") != "application/json" || response.Header.Get("Retry-After") != "" {
			t.Fatal("audit point GET lost TLS, no-store, nosniff or its closed JSON response contract")
		}
		if response.StatusCode != http.StatusOK {
			var denied map[string]json.RawMessage
			if json.Unmarshal(data, &denied) != nil || len(denied) != 1 || denied["error"] == nil {
				t.Fatal("audit point GET denial disclosed a projection or backend diagnostic")
			}
		}
		return response.StatusCode, data
	}
	before = accessCount()
	if c.HTTPAuditGet == nil {
		status, data := invoke(target.ID(), cookies)
		if status != http.StatusNotFound || bytes.Contains(data, []byte(target.ID())) || accessCount() != before {
			t.Fatal("direct-only audit investigation implicitly registered an HTTP disclosure surface")
		}
		return
	}
	if c.HTTPRate == nil {
		t.Fatal("audit point GET lacks the selected native shared administrative admission owner")
	}
	quotaState := func() [2]int64 {
		t.Helper()
		var counts [2]int64
		if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM public.rate_limit_atomic_commands),
 (SELECT count(*) FROM public.rate_limit_states)`).Scan(&counts[0], &counts[1]); err != nil {
			t.Fatal("audit point GET lacks durable atomic admission and shared quota state", err)
		}
		return counts
	}
	quota := quotaState()
	statusCode, unauthenticated := invoke(target.ID(), nil)
	if statusCode != http.StatusForbidden || quotaState() != quota || accessCount() != before {
		t.Fatal("audit point GET without the genuine session reached quota or protected record access", statusCode)
	}
	statusCode, projected := invoke(target.ID(), cookies)
	quota[0]++
	quota[1] += 3
	before++
	if statusCode != http.StatusOK || quotaState() != quota || accessCount() != before {
		t.Fatal("audit point GET did not persist one atomic actor/tenant/IP admission and one protected access event", statusCode)
	}
	assertReferenceAuditGetHTTPProjection(t, projected, target)
	statusCode, repeated := invoke(target.ID(), cookies)
	quota[0]++
	before++
	if statusCode != http.StatusOK || !bytes.Equal(projected, repeated) || quotaState() != quota || accessCount() != before {
		t.Fatal("repeated bodyless audit point GET reused a quota debit or protected access event", statusCode)
	}
	for _, denied := range []struct {
		name   string
		id     string
		debits bool
	}{
		{"absent record", string(absent), true},
		{"foreign tenant record", foreign.ID(), true},
		{"denied event class", deniedEvent.ID(), true},
		{"ungranted neighboring record", neighbor.ID(), false},
	} {
		statusCode, data := invoke(denied.id, cookies)
		if denied.debits {
			quota[0]++
		}
		before++
		if statusCode != http.StatusForbidden || !bytes.Equal(data, unauthenticated) || quotaState() != quota || accessCount() != before {
			t.Fatal(denied.name, "did not preserve the identical HTTP denial, exact admission boundary and one protected access event", statusCode)
		}
	}
	assertReferenceAuditGetAccessRecords(t, ctx, f, actor.user, []string{target.ID(), neighbor.ID(), foreign.ID(), deniedEvent.ID(), string(absent), target.Actor().ID(), target.Subject().ID(), "audit-get-private-"})
}

func assertReferenceAuditGetHTTPProjection(t *testing.T, data []byte, target audit.Record) {
	t.Helper()
	var envelope map[string]json.RawMessage
	if json.Unmarshal(data, &envelope) != nil || len(envelope) != 1 || envelope["record"] == nil {
		t.Fatal("audit point GET returned fields outside the closed record envelope")
	}
	var record map[string]json.RawMessage
	if json.Unmarshal(envelope["record"], &record) != nil || len(record) != 5 {
		t.Fatal("audit point GET returned fields outside its safe metadata projection")
	}
	for _, name := range []string{"recordID", "tenantID", "eventType", "occurredAt", "fields"} {
		if record[name] == nil {
			t.Fatal("audit point GET omitted required safe record metadata")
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
	if json.Unmarshal(envelope["record"], &projected) != nil || projected.RecordID != target.ID() || projected.TenantID != string(otpTenant) || projected.EventType != target.Action() || !projected.OccurredAt.Equal(target.OccurredAt()) || len(projected.Fields) != 2 {
		t.Fatal("audit point GET did not return precisely the requested mapped-tenant record")
	}
	var fields []map[string]json.RawMessage
	if json.Unmarshal(record["fields"], &fields) != nil || len(fields) != 2 {
		t.Fatal("audit point GET lost its fixed projected identifier fields")
	}
	for _, field := range fields {
		if len(field) != 3 || field["name"] == nil || field["value"] == nil || field["redacted"] == nil {
			t.Fatal("audit point GET returned an identifier field outside the closed projection")
		}
	}
	visible, hidden := projected.Fields[0], projected.Fields[1]
	if visible.Name != "actor.id" || visible.Redacted || visible.Value != target.Actor().ID() || hidden.Name != "subject.id" || !hidden.Redacted || hidden.Value != "" {
		t.Fatal("audit point GET did not preserve the exact actor grant and empty redacted subject")
	}
}

func assertReferenceAuditGetPrivileges(t *testing.T, ctx context.Context, selected *referenceAuditGetPolicy) {
	t.Helper()
	for _, role := range []struct {
		name string
		pool *pgxpool.Pool
		read bool
	}{{selected.roles.Reader, selected.reader, true}, {selected.roles.Writer, selected.writer, false}} {
		var current string
		var isolated, canRead, canAppend, noTableWrites bool
		err := role.pool.QueryRow(ctx, `SELECT current_user,
 NOT r.rolsuper AND NOT r.rolinherit AND NOT r.rolcreaterole AND NOT r.rolcreatedb AND NOT r.rolreplication AND NOT r.rolbypassrls
 AND NOT EXISTS (SELECT FROM pg_catalog.pg_auth_members WHERE member=r.oid)
 AND NOT EXISTS (SELECT FROM pg_catalog.pg_class WHERE relowner=r.oid),
 has_table_privilege(current_user,'audit.records','SELECT'),
 has_function_privilege(current_user,'audit.append_record(text,timestamptz,timestamptz,text,smallint,text,text,text,text,smallint,text,bytea,bytea)','EXECUTE'),
 NOT has_table_privilege(current_user,'audit.records','INSERT,UPDATE,DELETE,TRUNCATE')
 AND NOT has_any_column_privilege(current_user,'audit.records','INSERT,UPDATE')
 FROM pg_catalog.pg_roles r WHERE r.rolname=current_user`).Scan(&current, &isolated, &canRead, &canAppend, &noTableWrites)
		if err != nil || current != role.name || !isolated || canRead != role.read || canAppend == role.read || !noTableWrites {
			t.Fatal("effective audit pool role is not isolated reader-only or append-only")
		}
		statement := "SELECT record_id FROM audit.records LIMIT 1"
		if role.read {
			statement = "DELETE FROM audit.records WHERE false"
		}
		_, err = role.pool.Exec(ctx, statement)
		var denied *pgconn.PgError
		if !errors.As(err, &denied) || denied.Code != "42501" {
			t.Fatal("isolated audit pool did not reject an actual forbidden table operation")
		}
	}
}

func assertReferenceAuditGetAccessRecords(t *testing.T, ctx context.Context, f liveStores, actor identity.UserID, excluded []string) {
	t.Helper()
	rows, err := f.pool.Raw().Query(ctx, `SELECT canonical_record FROM audit.records WHERE tenant_id=$1 AND actor_id=$2 AND action='identity.audit.get'`, otpTenant, string(actor))
	if err != nil {
		t.Fatal("read immutable investigation access evidence")
	}
	defer rows.Close()
	seen := make(map[string]bool)
	for rows.Next() {
		var canonical []byte
		if err := rows.Scan(&canonical); err != nil {
			t.Fatal("read bounded access record")
		}
		record, err := audit.ParseCanonicalJSON(canonical, audit.DefaultLimits())
		if err != nil || record.Actor().ID() != string(actor) || record.Context().TenantID() != string(otpTenant) || record.Action() != "identity.audit.get" || record.Subject().Type() != "audit_investigation" || record.Subject().ID() == "" || seen[record.Subject().ID()] || record.ReasonCode() != "reviewed" || record.Attributes()["retention.class"] != "protected" {
			t.Fatal("access event lost authenticated investigator, protected retention, reason or fresh investigation identity")
		}
		seen[record.Subject().ID()] = true
		attributes := record.Attributes()
		digest, digestErr := hex.DecodeString(attributes["query_projection_digest"])
		count, countErr := strconv.Atoi(attributes["result_count"])
		size, sizeErr := strconv.Atoi(attributes["result_bytes"])
		if len(attributes) != 4 || digestErr != nil || len(digest) != 32 || countErr != nil || sizeErr != nil ||
			(record.Outcome() == audit.OutcomeSucceeded && (count != 1 || size <= 0 || size > 16<<10)) ||
			(record.Outcome() == audit.OutcomeDenied && (count != 0 || size != 0)) ||
			(record.Outcome() != audit.OutcomeSucceeded && record.Outcome() != audit.OutcomeDenied) {
			t.Fatal("access event retained more than a bounded projection digest and safe result counters")
		}
		for _, value := range excluded {
			if strings.Contains(string(canonical), value) {
				t.Fatal("access audit retained raw target identity or returned event data")
			}
		}
	}
	if rows.Err() != nil || len(seen) == 0 {
		t.Fatal("access event evidence was incomplete")
	}
}
