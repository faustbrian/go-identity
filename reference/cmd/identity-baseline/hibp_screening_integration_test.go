//go:build integration

package main

import (
	"context"
	"crypto/sha1" // #nosec G505 -- the HIBP range protocol is defined over SHA-1 prefixes.
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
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
	dsn, _ := baselineTestDatabase(t, ctx)
	directory := filepath.Join(t.TempDir(), "baseline")
	if err := initializeCredentials(directory, time.Now()); err != nil {
		t.Fatal(err)
	}
	secrets, err := loadCredentials(directory, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	const breached = "synthetic-breached-screening"
	digest := sha1.Sum([]byte(breached)) // #nosec G401 -- HIBP range protocol.
	full := strings.ToUpper(hex.EncodeToString(digest[:]))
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
		if strings.TrimPrefix(r.URL.Path, "/range/") == full[:5] {
			body += full[5:] + ":42\r\n"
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
	o, err := parseOptions([]string{"serve", "--local-capture", "--directory", directory, "--dsn-file", "private-dsn", "--origin", "https://127.0.0.1:1"})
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
		request := baselineHIBPRequest("identity.password.signup", "identity.password.signup", "password-screening", "identity.password.signup", baselineTenant, command, command, audit.ActorInput{Kind: audit.ActorSystem, ID: baselineActor}, identity.PreAuthTransactionID(command), baselineSignupPolicy, secret)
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
	store, err := auditpg.New(pool.Raw(), auditpg.Config{})
	if err != nil {
		t.Fatal(err)
	}
	tenant, _ := audit.Tenant(baselineTenant)
	query, err := audit.NewQuery(audit.QueryInput{Tenant: tenant, Action: "identity.hibp.query_range", Limit: 16})
	if err != nil {
		t.Fatal(err)
	}
	page, err := store.Query(ctx, query)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]int{}
	for _, record := range page.Records {
		command := record.Attributes()["command.id"]
		if record.Actor().Kind() != audit.ActorSystem || record.Policy().PolicyID != baselineSignupPolicy || record.Context().CorrelationID() != command {
			t.Fatal("a screening audit record lost its signup attribution", fmt.Sprint(record.Actor().Kind()), record.Policy().PolicyID)
		}
		seen[command]++
	}
	if seen[string(clean)] != 1 || seen[string(positive)] != 1 {
		t.Fatal("each answered check did not leave exactly one acknowledged audit record", seen[string(clean)], seen[string(positive)])
	}
}
