//go:build integration

package main

import (
	"bytes"
	"context"
	"crypto/sha1" // #nosec G505 -- the HIBP range protocol is defined over SHA-1 prefixes.
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	identity "github.com/faustbrian/go-identity"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/risk/hibp"
	primitive "github.com/faustbrian/go-password/v2"
	database "github.com/faustbrian/go-postgres"
)

// TestBaselineDefaultScreeningIsObserved proves the default (non-lifecycle)
// graph screens passwords through the Reference observed composition: only a
// padded five-hex SHA-1 prefix leaves the process, a breached password is a
// positive breach fact, an unavailable provider is never clean, and every
// provider query leaves one acknowledged security audit record attributed to
// the signup command and policy.
func TestBaselineDefaultScreeningIsObserved(t *testing.T) {
	ctx, stop := context.WithTimeout(context.Background(), 40*time.Second)
	defer stop()
	dsn, connection := baselineTestDatabase(t, ctx)
	directory := filepath.Join(t.TempDir(), "baseline")
	if err := initializeCredentials(directory, time.Now()); err != nil {
		t.Fatal(err)
	}
	secrets, err := loadCredentials(directory, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	const breached, breachedSignup = "synthetic-breached-screening", "synthetic-breached-signup"
	hash := func(password string) string {
		digest := sha1.Sum([]byte(password)) // #nosec G401 -- HIBP range protocol.
		return strings.ToUpper(hex.EncodeToString(digest[:]))
	}
	full, fullSignup := hash(breached), hash(breachedSignup)
	prefixShape := regexp.MustCompile(`^/range/[0-9A-F]{5}$`)
	var mu sync.Mutex
	unavailable := false
	var paths []string
	provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.Host != "api.pwnedpasswords.com" || !prefixShape.MatchString(r.URL.Path) || r.URL.RawQuery != "" || r.Header.Get("Add-Padding") != "true" || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" || r.ContentLength > 0 {
			t.Error("provider request was not a padded bare five-hex prefix")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		paths = append(paths, r.URL.Path)
		down := unavailable
		mu.Unlock()
		if down {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		body := strings.Repeat("0", 35) + ":0\r\n"
		for _, breach := range []string{full, fullSignup} {
			if strings.TrimPrefix(r.URL.Path, "/range/") == breach[:5] {
				body += breach[5:] + ":42\r\n"
			}
		}
		_, _ = io.WriteString(w, body)
	}))
	defer provider.Close()
	outbound := provider.Client().Transport.(*http.Transport).Clone()
	outbound.TLSClientConfig.ServerName = "example.com"
	outbound.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, network, provider.Listener.Addr().String())
	}
	defer outbound.CloseIdleConnections()
	pool, err := database.New(ctx, database.Config{DSN: dsn, MaxConns: 4})
	if err != nil {
		t.Fatal("owned native pool unavailable")
	}
	defer pool.Close(context.Background())
	mailbox, err := openLocalMailbox(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer mailbox.Close()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal("owned loopback listener unavailable")
	}
	defer listener.Close()
	origin := "https://" + listener.Addr().String()
	o, err := parseOptions([]string{"serve", "--local-capture", "--directory", directory, "--dsn-file", "private-dsn", "--origin", origin})
	if err != nil {
		t.Fatal(err)
	}
	graph, err := composeBaseline(ctx, o, secrets, pool, mailbox, outbound)
	if err != nil {
		t.Fatal("default graph rejected", err)
	}
	defer graph.close(context.Background())
	if graph.screening == nil || graph.changeScreening != nil || graph.lifecycle != nil {
		t.Fatal("the default graph did not select exactly the observed signup screening")
	}
	if err := migrateBaselineWithRequest(ctx, graph.stores, directory, migrationRequestName(o), syncDirectory); err != nil {
		t.Fatal("native migrations rejected", err)
	}
	if err := graph.features.Initialize(ctx); err != nil || !graph.server.Readiness(ctx).Ready {
		t.Fatal("the default graph could not initialize", err)
	}
	lifetime, cancel := context.WithCancel(ctx)
	completed := make(chan error, 1)
	go func() { completed <- serveBaselineOnListener(lifetime, graph, o, secrets, io.Discard, listener) }()
	defer func() {
		cancel()
		select {
		case <-completed:
		case <-time.After(6 * time.Second):
			t.Error("the served graph did not drain")
		}
	}()
	assess := func(candidate string) (identity.CommandID, risk.Signal, error) {
		t.Helper()
		command, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		secret, err := primitive.NewSecret([]byte(candidate))
		if err != nil {
			t.Fatal(err)
		}
		defer secret.Destroy()
		request := baselineHIBPRequest("identity.password.signup", "identity.password.signup", "password-screening", "identity.password.signup", baselineTenant, command, command, audit.ActorInput{Kind: audit.ActorSystem, ID: baselineActor}, identity.PreAuthTransactionID(command), baselineSignupScreeningAudit, secret)
		request.PolicyVersion, request.Attribution.PolicyVersion = baselineHIBPScreeningProfile, baselineSignupPolicyRevision
		signal, err := graph.screening.Assess(ctx, request)
		return command, signal, err
	}
	clean, signal, err := assess("synthetic-clean-screening")
	if err != nil || signal.State != risk.SignalClean || signal.BreachCount != 0 {
		t.Fatal("a clean password was not a clean fact", signal.State, err)
	}
	positive, signal, err := assess(breached)
	if err != nil || signal.State != risk.SignalPositive || signal.BreachCount != 42 {
		t.Fatal("a breached password was not its exact positive breach fact", signal.State, signal.BreachCount, err)
	}
	mu.Lock()
	unavailable = true
	mu.Unlock()
	if _, signal, err := assess("synthetic-unavailable-screening"); err == nil || signal.State == risk.SignalClean {
		t.Fatal("an unavailable provider produced a clean fact", signal.State)
	} else if check := (*hibp.CheckError)(nil); !errors.As(err, &check) || check.Outcome != hibp.OutcomeUnavailable {
		t.Fatal("an unavailable provider was not an unavailable check", err)
	}
	mu.Lock()
	for _, path := range paths {
		if strings.Contains(path, full[5:]) || strings.Contains(strings.ToLower(path), "synthetic") {
			t.Error("the provider saw more than the five-hex prefix")
		}
	}
	queried := len(paths)
	mu.Unlock()
	if queried != 3 {
		t.Fatal("each check did not make exactly one provider query", queried)
	}
	seen := map[string]int{}
	for _, record := range baselineHIBPAuditRecords(t, ctx, pool) {
		command := record.Attributes()["command.id"]
		if record.Actor().Kind() != audit.ActorSystem || record.Policy().PolicyID != baselineSignupScreeningAudit || record.Context().CorrelationID() != command {
			t.Fatal("a screening audit record lost its signup attribution", fmt.Sprint(record.Actor().Kind()), record.Policy().PolicyID)
		}
		seen[command]++
	}
	if seen[string(clean)] != 1 || seen[string(positive)] != 1 {
		t.Fatal("each answered check did not leave exactly one acknowledged audit record", seen[string(clean)], seen[string(positive)])
	}
	mu.Lock()
	unavailable = false
	mu.Unlock()
	signup := baselineHTTPSignup(t, ctx, origin, secrets.Certificate)
	accounts := func() (users, sessions int) {
		t.Helper()
		if err := connection.QueryRow(ctx, `SELECT (SELECT count(*) FROM identity.users), (SELECT count(*) FROM session_store.sessions)`).Scan(&users, &sessions); err != nil {
			t.Fatal(err)
		}
		return users, sessions
	}
	evidence := func() (queries, audited int) {
		t.Helper()
		mu.Lock()
		queries = len(paths)
		mu.Unlock()
		return queries, len(baselineHIBPAuditRecords(t, ctx, pool))
	}
	// A breached password, distinct from the one screened above so the
	// private range cache cannot answer it, is screened and audited and the
	// signup refused. Its HTTP status is pinned once the password workflow
	// answers a breach with its own definite refusal; it must already never
	// succeed, and the evidence separates it from the audit fault below: a
	// breach is audited and leaves nothing in custody.
	queries, audited := evidence()
	if status, code, committed := signup(breachedSignup); status >= 200 && status < 300 || committed {
		t.Fatal("a breached password was accepted at HTTP signup", status, code)
	}
	if q, a := evidence(); q != queries+1 || a != audited+1 {
		t.Fatal("the breached signup was not screened and audited exactly once", q-queries, a-audited)
	}
	if pending, err := graph.audits.Pending(ctx); err != nil || pending != 0 {
		t.Fatal("the audited breach left a batch in custody", pending, err)
	}
	if users, sessions := accounts(); users != 0 || sessions != 0 {
		t.Fatal("a refused breached signup left an account or session", users, sessions)
	}
	// Fault the primary audit store for HIBP records only, independent of
	// filesystem permissions: the provider is still queried, no record
	// lands, and fail-closed delivery makes signup unavailable, so no clean
	// signal reaches it.
	if _, err := connection.Exec(ctx, `CREATE FUNCTION public.baseline_hibp_audit_fault() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN RAISE EXCEPTION 'synthetic HIBP audit fault'; END$$;
CREATE TRIGGER baseline_hibp_audit_fault BEFORE INSERT ON audit.records FOR EACH ROW WHEN (NEW.action = 'identity.hibp.query_range') EXECUTE FUNCTION public.baseline_hibp_audit_fault()`); err != nil {
		t.Fatal("install the HIBP audit fault", err)
	}
	queries, audited = evidence()
	status, code, committed := signup("synthetic-clean-unaudited")
	if _, err := connection.Exec(ctx, `DROP TRIGGER baseline_hibp_audit_fault ON audit.records; DROP FUNCTION public.baseline_hibp_audit_fault()`); err != nil {
		t.Fatal("remove the HIBP audit fault", err)
	}
	if status != http.StatusServiceUnavailable || code != "unavailable" || committed {
		t.Fatal("signup was not unavailable when its screening audit failed", status, code)
	}
	if q, a := evidence(); q != queries+1 || a != audited {
		t.Fatal("the unaudited signup was not screened without an audit record", q-queries, a-audited)
	}
	if users, sessions := accounts(); users != 0 || sessions != 0 {
		t.Fatal("an unaudited signup left an account or session", users, sessions)
	}
	// The failed primary append was refused synchronously, not reported as
	// a deferred success: custody kept the record, and replaying it after
	// the fault delivers the audit of the real provider query, attributed
	// to signup, while the signup stays refused.
	if pending, err := graph.audits.Pending(ctx); err != nil || pending != 1 {
		t.Fatal("audit custody did not retain the refused HIBP record", pending, err)
	}
	if err := graph.audits.Reconcile(ctx); err != nil {
		t.Fatal("replay the retained HIBP record", err)
	}
	if pending, err := graph.audits.Pending(ctx); err != nil || pending != 0 {
		t.Fatal("audit custody kept the replayed HIBP record", pending, err)
	}
	records := baselineHIBPAuditRecords(t, ctx, pool)
	if len(records) != audited+1 {
		t.Fatal("the replay did not deliver exactly the refused signup's HIBP record", len(records)-audited)
	}
	for _, record := range records {
		if record.Policy().PolicyID != baselineSignupScreeningAudit {
			t.Fatal("a replayed HIBP record lost its signup attribution", record.Policy().PolicyID)
		}
	}
	if users, sessions := accounts(); users != 0 || sessions != 0 {
		t.Fatal("replaying the HIBP record completed the refused signup", users, sessions)
	}
	if status, code, committed := signup("synthetic-clean-audited"); status != http.StatusOK || !committed {
		t.Fatal("a clean, audited signup was refused", status, code)
	}
	if users, _ := accounts(); users != 1 {
		t.Fatal("the clean signup did not create exactly one account", users)
	}

}

// baselineHTTPSignup returns a signup call against the served baseline that
// reports the HTTP status, the error code and whether the signup committed.
func baselineHTTPSignup(t *testing.T, ctx context.Context, origin, certificate string) func(password string) (int, string, bool) {
	t.Helper()
	trust := x509.NewCertPool()
	if !trust.AppendCertsFromPEM([]byte(certificate)) {
		t.Fatal("baseline certificate unusable")
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: trust, MinVersion: tls.VersionTLS13}}
	t.Cleanup(transport.CloseIdleConnections)
	// Signup requires the flow cookie preauth-issue sets, as a browser
	// returns it.
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: transport, Jar: jar, Timeout: 8 * time.Second}
	post := func(path string, body any, key string) (int, []byte) {
		t.Helper()
		wire, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, origin+path, bytes.NewReader(wire))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", origin)
		if key != "" {
			r.Header.Set("Idempotency-Key", key)
		}
		response, err := client.Do(r)
		if err != nil {
			t.Fatal("baseline HTTPS request failed", err)
		}
		payload, err := io.ReadAll(io.LimitReader(response.Body, 16385))
		_ = response.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		return response.StatusCode, payload
	}
	attempt := 0
	return func(password string) (int, string, bool) {
		t.Helper()
		attempt++
		status, body := post("/v1/session/preauth-issue", map[string]string{"method": "signup"}, "")
		var flow sessionhttp.PreAuthResponse
		if status != http.StatusOK || json.Unmarshal(body, &flow) != nil || !flow.Issued {
			t.Fatal("signup flow not issued", status)
		}
		address := fmt.Sprintf("screening-%d@example.invalid", attempt)
		status, body = post("/v1/password/signup", map[string]any{"flowID": string(flow.FlowID), "email": address, "password": password, "callbackURL": origin + "/confirm"}, fmt.Sprintf("screening-signup-%04d-idempotency", attempt))
		var out struct {
			CommitOutcome string `json:"commitOutcome"`
			Error         string `json:"error"`
		}
		_ = json.Unmarshal(body, &out)
		return status, out.Error, out.CommitOutcome == "committed"
	}
}

// baselineHIBPAuditRecords pages through every acknowledged HIBP range-query
// security audit record of the baseline tenant, to the final page.
func baselineHIBPAuditRecords(t *testing.T, ctx context.Context, pool *database.Pool) []audit.Record {
	t.Helper()
	store, err := auditpg.New(pool.Raw(), auditpg.Config{})
	if err != nil {
		t.Fatal(err)
	}
	tenant, _ := audit.Tenant(baselineTenant)
	var records []audit.Record
	var after audit.Cursor
	for pages := 0; ; pages++ {
		if pages > 64 {
			t.Fatal("HIBP audit paging did not end")
		}
		query, err := audit.NewQuery(audit.QueryInput{Tenant: tenant, Action: "identity.hibp.query_range", Limit: 16, After: after})
		if err != nil {
			t.Fatal(err)
		}
		page, err := store.Query(ctx, query)
		if err != nil {
			t.Fatal(err)
		}
		records = append(records, page.Records...)
		if page.Next == (audit.Cursor{}) {
			return records
		}
		after = page.Next
	}
}
