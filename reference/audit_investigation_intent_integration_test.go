//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestReferencePostgresAuthenticatedAuditInvestigationIntent(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true,
		auditSearch: true, auditInvestigationIntents: true,
	}, true)
}

func TestReferencePostgresAuthenticatedAuditInvestigationIntentHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true,
		auditSearch: true, auditInvestigationIntents: true, auditSearchHTTP: true, auditListHTTP: true,
	}, true)
}

func proveReferenceAuditInvestigationIntent(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, pools *referenceAuditGetPolicy, policy *referenceAuditSearchPolicy, client *http.Client, base, origin string, messages <-chan string, https, export, exportHTTPS bool, sessionSameSite http.SameSite) {
	t.Helper()
	transport := *client
	transport.Jar = nil
	cookies, csrf := referenceImpersonationAdmin(t, ctx, &transport, base, origin, features, workers, messages, "audit-intent-investigator")
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal("resolve genuine password/TOTP investigator session", err)
	}
	actor := organizationHumanFromSession(t, ctx, sessions, cookies, csrf)
	proveReferenceAuditInvestigationForCookie(t, ctx, f, features, pools, policy, &transport, base, origin, actor.user, cookies[0], csrf, https, export, exportHTTPS, sessionSameSite)
}

func proveReferenceAuditInvestigationForCookie(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, pools *referenceAuditGetPolicy, policy *referenceAuditSearchPolicy, client *http.Client, base, origin string, actor identity.UserID, cookie *http.Cookie, csrf string, https, export, exportHTTPS bool, sessionSameSite http.SameSite) {
	t.Helper()
	if pools == nil || policy == nil {
		t.Fatal("retained investigation intent requires the restricted audit pools and exact-predicate policy")
	}
	for _, privilegeSQL := range []func(auditpg.RoleNames) (string, error){auditpg.PrivilegeSQL, auditpg.CommittedQueryPrivilegeSQL, auditpg.InvestigationIntentPrivilegeSQL} {
		grants, err := privilegeSQL(pools.roles)
		if err != nil {
			t.Fatal("resolve restricted native investigation intent grants", err)
		}
		if _, err := f.pool.Raw().Exec(ctx, grants); err != nil {
			t.Fatal("grant migrated audit append, query snapshot and sealed intent functions", err)
		}
	}
	assertReferenceAuditGetPrivileges(t, ctx, pools)
	transport := *client
	transport.Jar = nil
	if actor == "" || cookie == nil || !cookie.HttpOnly {
		t.Fatal("retained query requires one genuine original ordinary session cookie")
	}
	token, err := session.ParseToken(cookie.Value)
	if err != nil {
		t.Fatal("parse original investigation intent cookie", err)
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal("bind original investigation intent cookie custody", err)
	}
	investigator, err := features.AuditInvestigation(credential)
	if err != nil {
		t.Fatal("resolve authenticated retained-query consumer", err)
	}
	subject, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal("generate isolated exact query predicate", err)
	}
	policy.mu.Lock()
	policy.actor = actor
	policy.predicates = map[[2]string]bool{{"audit_search_subject", string(subject)}: true}
	policy.mu.Unlock()
	from := time.Now().UTC().Truncate(time.Microsecond).Add(-time.Hour)
	builder, err := audit.NewBuilder(audit.BuilderConfig{Clock: func() time.Time { return from.Add(time.Minute) }})
	if err != nil {
		t.Fatal("construct isolated retained-query fixture chronology", err)
	}
	record, err := builder.Build(audit.RecordInput{
		OccurredAt: from, Action: "identity.session.create", Outcome: audit.OutcomeSucceeded,
		Actor:   audit.ActorInput{Kind: audit.ActorHuman, ID: "audit-intent-visible-actor"},
		Subject: audit.SubjectInput{Type: "user", ID: string(subject)}, Context: audit.ContextInput{TenantID: string(otpTenant)},
		Changes: audit.ChangeSetInput{NoChange: true}, Attributes: map[string]string{"retention.class": "protected"},
	})
	if err != nil {
		t.Fatal("build exact retained-query target", err)
	}
	redactor, err := audit.NewRedactor(audit.RedactionRules{AllowedAttributes: []string{"retention.class"}})
	if err != nil {
		t.Fatal("construct explicit retained-query fixture redactor", err)
	}
	record, err = redactor.Redact(ctx, record)
	if err != nil {
		t.Fatal("redact retained-query target before persistence", err)
	}
	sink, err := auditpg.New(f.pool.Raw(), auditpg.Config{})
	if err != nil {
		t.Fatal("construct real retained-query target writer", err)
	}
	if _, err := sink.Append(ctx, record); err != nil {
		t.Fatal("persist exact retained-query target", err)
	}
	request := reference.AuditSearchRequest{
		TenantID: otpTenant, From: from, To: from.Add(2 * time.Minute), Limit: 10,
		Predicates: reference.AuditIndexedPredicates{EventTypes: []string{"identity.session.create"}, SubjectIDs: []identity.UserID{identity.UserID(subject)}},
		Projection: reference.AuditProjectionSpec{Fields: []reference.AuditFieldName{reference.AuditActorID}},
	}
	readHTTPS := func(path string, search bool) reference.AuditSearchResult {
		t.Helper()
		if !strings.HasPrefix(base, "https://") {
			t.Fatal("retained investigation HTTPS witness requires genuine TLS")
		}
		query := url.Values{
			"from": {request.From.Format(time.RFC3339Nano)}, "to": {request.To.Format(time.RFC3339Nano)},
			"limit": {strconv.FormatUint(uint64(request.Limit), 10)},
		}
		if search {
			for key, value := range map[string]string{"fields": "actor.id", "eventTypes": "identity.session.create", "subjectIDs": string(subject)} {
				encoded, err := json.Marshal([]string{value})
				if err != nil {
					t.Fatal("encode singleton retained Search query field", err)
				}
				query.Set(key, string(encoded))
			}
		}
		httpRequest, err := http.NewRequestWithContext(ctx, http.MethodGet, base+path+"?"+query.Encode(), nil)
		if err != nil {
			t.Fatal("construct retained-query HTTPS request", err)
		}
		httpRequest.Header.Set("Origin", origin)
		httpRequest.AddCookie(cookie)
		response, err := transport.Do(httpRequest)
		if err != nil {
			t.Fatal("perform original-cookie retained-query HTTPS read", err)
		}
		data, readErr := io.ReadAll(io.LimitReader(response.Body, 8193))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(data) > 8192 || response.StatusCode != http.StatusOK || response.TLS == nil ||
			response.Header.Get("Content-Type") != "application/json" || response.Header.Get("Cache-Control") != "no-store" ||
			len(response.Header.Values("Set-Cookie")) != 0 || response.Header.Get("X-CSRF-Token") != "" {
			t.Fatal("retained-query HTTPS response lost bounded TLS JSON and original-cookie custody", response.StatusCode)
		}
		for _, secret := range []string{string(subject), cookie.Value, csrf} {
			if bytes.Contains(data, []byte(secret)) {
				t.Fatal("retained-query HTTPS response disclosed a hidden subject or credential")
			}
		}
		var wire struct {
			Records []struct {
				RecordID   identity.AuditID  `json:"recordID"`
				TenantID   identity.TenantID `json:"tenantID"`
				EventType  string            `json:"eventType"`
				OccurredAt time.Time         `json:"occurredAt"`
				Fields     []struct {
					Name     reference.AuditFieldName `json:"name"`
					Value    string                   `json:"value"`
					Redacted bool                     `json:"redacted"`
				} `json:"fields"`
			} `json:"records"`
			NextCursor      string                   `json:"nextCursor"`
			InvestigationID identity.InvestigationID `json:"investigationId"`
			QueryDigest     string                   `json:"queryDigest"`
		}
		decoder := json.NewDecoder(bytes.NewReader(data))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&wire); err != nil || decoder.Decode(new(any)) != io.EOF {
			t.Fatal("decode closed retained-query HTTPS response", err)
		}
		digest, err := hex.DecodeString(wire.QueryDigest)
		if err != nil || len(digest) != 32 || wire.QueryDigest != hex.EncodeToString(digest) {
			t.Fatal("retained-query HTTPS response lost its lowercase hexadecimal query digest")
		}
		out := reference.AuditSearchResult{InvestigationID: wire.InvestigationID, NextCursor: wire.NextCursor, QueryDigest: [32]byte(digest)}
		for _, record := range wire.Records {
			projection := reference.AuditProjection{RecordID: record.RecordID, TenantID: record.TenantID, EventType: record.EventType, OccurredAt: record.OccurredAt}
			for _, field := range record.Fields {
				value := identity.AttributeScalar{}
				if !field.Redacted {
					value = identity.AttributeScalar{Kind: identity.AttributeString, String: field.Value}
				} else if field.Value != "" {
					t.Fatal("retained-query HTTPS response returned a redacted field value")
				}
				projection.Fields = append(projection.Fields, reference.AuditProjectedField{Name: field.Name, Redacted: field.Redacted, Value: value})
			}
			out.Records = append(out.Records, projection)
		}
		return out
	}
	var page reference.AuditSearchResult
	if https {
		page = readHTTPS("/v1/audit/search", true)
	} else {
		page, err = investigator.AuditSearch(ctx, request)
	}
	if err != nil || len(page.Records) != 1 || page.NextCursor != "" || !page.InvestigationID.Valid() || page.QueryDigest == ([32]byte{}) {
		t.Fatal("authenticated exact Search did not return a retained typed investigation handle and digest", err)
	}
	projection := page.Records[0]
	if projection.RecordID != identity.AuditID(record.ID()) || projection.TenantID != otpTenant || projection.EventType != record.Action() || !projection.OccurredAt.Equal(record.OccurredAt()) ||
		len(projection.Fields) != 1 || projection.Fields[0].Name != reference.AuditActorID || projection.Fields[0].Redacted ||
		projection.Fields[0].Value != (identity.AttributeScalar{Kind: identity.AttributeString, String: record.Actor().ID()}) {
		t.Fatal("retained Search changed its exact match or permission-filtered safe projection")
	}

	// Copy the complete configuration so the new connection retains SET ROLE;
	// reopening only the DSN would silently recover the fixture owner's rights.
	reopenedConfig := pools.reader.Config().Copy()
	reopened, err := pgxpool.NewWithConfig(ctx, reopenedConfig)
	if err != nil {
		t.Fatal("reopen independent least-privilege intent reader pool", err)
	}
	t.Cleanup(reopened.Close)
	durable, err := auditpg.New(reopened, auditpg.Config{})
	if err != nil {
		t.Fatal("construct independent durable intent reader", err)
	}
	queryJSON, err := json.Marshal(request)
	if err != nil {
		t.Fatal("encode exact query for plaintext exclusion witness", err)
	}
	excluded := []string{string(subject), record.ID(), "identity.session.create", request.From.Format(time.RFC3339Nano), request.To.Format(time.RFC3339Nano), string(queryJSON), cookie.Value, csrf}
	assertIntent := func(investigation identity.InvestigationID, digest [32]byte, action string) {
		t.Helper()
		intent, err := durable.ReadInvestigationIntent(ctx, string(otpTenant), string(investigation), string(actor), digest)
		if err != nil || intent.TenantID != string(otpTenant) || intent.InvestigationID != string(investigation) ||
			intent.ActorID != string(actor) || intent.QueryDigest != digest || intent.AuditRecordID != string(investigation) || len(intent.Sealed) < 28 {
			t.Fatal("a new restricted pool could not recover the exact committed sealed query association", err)
		}
		var canonical []byte
		if err := f.pool.Raw().QueryRow(ctx, `SELECT canonical_record FROM audit.records WHERE tenant_id=$1 AND record_id=$2`, otpTenant, intent.AuditRecordID).Scan(&canonical); err != nil {
			t.Fatal("read independently committed original access evidence", err)
		}
		access, err := audit.ParseCanonicalJSON(canonical, audit.DefaultLimits())
		if err != nil || access.Action() != action || access.Outcome() != audit.OutcomeSucceeded || access.Actor().Kind() != audit.ActorHuman ||
			access.Actor().ID() != string(actor) || access.Context().TenantID() != string(otpTenant) ||
			access.Subject().Type() != "audit_investigation" || access.Subject().ID() != string(investigation) || access.ReasonCode() != "reviewed" {
			t.Fatal("sealed intent lost its original exact protected investigator access record", err)
		}
		attributes := access.Attributes()
		evidenceDigest, digestErr := hex.DecodeString(attributes["query_projection_digest"])
		resultBytes, sizeErr := strconv.Atoi(attributes["result_bytes"])
		if len(attributes) != 4 || attributes["retention.class"] != "protected" || attributes["result_count"] != "1" ||
			digestErr != nil || len(evidenceDigest) != 32 || sizeErr != nil || resultBytes <= 0 || resultBytes > 1<<20 {
			t.Fatal("original protected access evidence lost bounded counters or retained extra query metadata")
		}
		for _, raw := range excluded {
			if raw != "" && (bytes.Contains(intent.Sealed, []byte(raw)) || bytes.Contains(canonical, []byte(raw))) {
				t.Fatal("sealed custody or original access evidence disclosed raw query predicates, target or credentials")
			}
		}
		changedDigest := digest
		changedDigest[0] ^= 0x80
		for _, lookup := range []struct {
			actor  string
			digest [32]byte
		}{{string(subject), digest}, {string(actor), changedDigest}} {
			denied, err := durable.ReadInvestigationIntent(ctx, string(otpTenant), string(investigation), lookup.actor, lookup.digest)
			if !errors.Is(err, auditpg.ErrInvestigationIntentNotFound) || denied.AuditRecordID != "" || len(denied.Sealed) != 0 {
				t.Fatal("different valid original actor or digest recovered retained query custody", err)
			}
		}
	}
	assertIntent(page.InvestigationID, page.QueryDigest, "identity.audit.search")
	var list reference.AuditListResult
	if https {
		wire := readHTTPS("/v1/audit/list", false)
		list = reference.AuditListResult{Records: wire.Records, NextCursor: wire.NextCursor, InvestigationID: wire.InvestigationID, QueryDigest: wire.QueryDigest}
	} else {
		list, err = investigator.AuditList(ctx, reference.AuditListRequest{TenantID: otpTenant, From: request.From, To: request.To, Limit: request.Limit})
	}
	if err != nil || len(list.Records) != 1 || list.Records[0].RecordID != identity.AuditID(record.ID()) || list.NextCursor != "" ||
		!list.InvestigationID.Valid() || list.InvestigationID == page.InvestigationID || list.QueryDigest == ([32]byte{}) || list.QueryDigest == page.QueryDigest {
		t.Fatal("authenticated List did not retain a distinct typed query handle without a continuation", err)
	}
	listed := list.Records[0]
	if listed.TenantID != otpTenant || listed.EventType != record.Action() || !listed.OccurredAt.Equal(record.OccurredAt()) ||
		len(listed.Fields) != 2 || listed.Fields[0].Name != reference.AuditActorID || listed.Fields[0].Redacted ||
		listed.Fields[0].Value != (identity.AttributeScalar{Kind: identity.AttributeString, String: record.Actor().ID()}) ||
		listed.Fields[1].Name != reference.AuditSubjectID || !listed.Fields[1].Redacted || listed.Fields[1].Value != (identity.AttributeScalar{}) {
		t.Fatal("retained List changed its authorized safe actor and hidden-subject projection")
	}
	assertIntent(list.InvestigationID, list.QueryDigest, "identity.audit.list")
	for _, restricted := range []*pgxpool.Pool{reopened, pools.writer} {
		var count int
		err := restricted.QueryRow(ctx, "SELECT count(*) FROM audit.investigation_intents").Scan(&count)
		denied, ok := errors.AsType[*pgconn.PgError](err)
		if !ok || denied.Code != "42501" {
			t.Fatal("intent function grants exposed direct sealed-query table SELECT", err)
		}
	}

	counts := func() (int, int) {
		t.Helper()
		var accesses, intents int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM audit.records WHERE tenant_id=$1 AND actor_id=$2 AND action IN ('identity.audit.search','identity.audit.list')`, otpTenant, string(actor)).Scan(&accesses); err != nil {
			t.Fatal("count exact original investigation access records", err)
		}
		if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM audit.investigation_intents WHERE tenant_id=$1 AND actor_id=$2`, otpTenant, string(actor)).Scan(&intents); err != nil {
			t.Fatal("count exact durable investigation intents", err)
		}
		return accesses, intents
	}
	beforeAccesses, beforeIntents := counts()
	if beforeAccesses != 2 || beforeIntents != 2 {
		t.Fatal("successful Search/List did not each commit exactly one original protected access and retained intent")
	}
	if export {
		later := proveReferenceAuditExport(t, ctx, f, investigator, pools, policy, actor, token, csrf, page, record, subject, from, sink)
		if exportHTTPS {
			proveReferenceAuditExportHTTPS(t, ctx, &transport, base, origin, cookie, csrf, page, record, later, policy, sessionSameSite)
		}
	}
	beforeAccesses, beforeIntents = counts()
	pairedFunction := "audit.commit_investigation_intent(text,text,text,text,bytea,bytea,bytea)"
	writerRole := pgx.Identifier{pools.roles.Writer}.Sanitize()
	if _, err := f.pool.Raw().Exec(ctx, "REVOKE EXECUTE ON FUNCTION "+pairedFunction+" FROM "+writerRole); err != nil {
		t.Fatal("remove only the isolated paired intent commit grant", err)
	}
	beforeAlerts := pools.alerts.Load()
	failed, readErr := investigator.AuditSearch(ctx, request)
	if _, err := f.pool.Raw().Exec(ctx, "GRANT EXECUTE ON FUNCTION "+pairedFunction+" TO "+writerRole); err != nil {
		t.Fatal("restore isolated paired intent commit grant", err)
	}
	if _, unavailable := errors.AsType[identity.UnavailableError](readErr); !unavailable || failed.Records != nil || failed.NextCursor != "" ||
		failed.InvestigationID != "" || failed.QueryDigest != ([32]byte{}) || pools.alerts.Load() <= beforeAlerts {
		t.Fatal("a missing paired commit grant disclosed a page or handle instead of a rejected-append failure", readErr)
	}
	afterAccesses, afterIntents := counts()
	if afterAccesses != beforeAccesses || afterIntents != beforeIntents {
		t.Fatal("rejected paired intent commit left a partial original access record or sealed query")
	}
}
