//go:build integration

package main

import (
	"bytes"
	"context"
	"errors"
	auditpg "github.com/faustbrian/go-audit/postgres"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk"
	primitive "github.com/faustbrian/go-password/v2"
	database "github.com/faustbrian/go-postgres"
)

// The opt-in lifecycle screens the real HTTPS signup walkthrough through the
// native owners: a disabled tenant is refused before any provider request, a
// restored tenant signs up again, and a native configuration change moves the
// same running graph to the next provider Client and retires the first.
func TestBaselineHIBPLifecycleJourney(t *testing.T) {
	proveBaselineHIBPLifecycle(t, false)
}

// With reset and change selected, one full walkthrough screens all three
// password flows through the lifecycle, attributed to its risk policy.
func TestBaselineHIBPLifecycleResetAndChangeAttribution(t *testing.T) {
	proveBaselineHIBPLifecycle(t, true)
}

func proveBaselineHIBPLifecycle(t *testing.T, full bool) {
	t.Helper()
	ctx, stop := context.WithTimeout(context.Background(), 60*time.Second)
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
	if full {
		if err := prepareChangeCredentials(directory); err != nil {
			t.Fatal(err)
		}
	}
	var calls atomic.Int32
	provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.Host != "api.pwnedpasswords.com" || !strings.HasPrefix(r.URL.Path, "/range/") || r.Header.Get("Add-Padding") != "true" {
			t.Error("provider request violated password privacy")
			w.WriteHeader(400)
			return
		}
		calls.Add(1)
		_, _ = io.WriteString(w, strings.Repeat("0", 35)+":0\r\n")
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
	args := []string{"serve", "--local-capture", "--directory", directory, "--dsn-file", "private-dsn", "--origin", "https://" + listener.Addr().String(), "--hibp-lifecycle"}
	if full {
		args = append(args, "--password-reset", "--password-change")
	}
	o, err := parseOptions(args)
	if err != nil {
		t.Fatal(err)
	}
	graph, err := composeBaseline(ctx, o, secrets, pool, mailbox, outbound)
	if err != nil {
		t.Fatal("lifecycle graph rejected", err)
	}
	defer graph.close(context.Background())
	if err := migrateBaselineWithRequest(ctx, graph.stores, directory, migrationRequestName(o), syncDirectory); err != nil {
		t.Fatal("baseline migrations rejected", err)
	}
	for range 2 {
		// A rerun finds the history installed and both epochs initialized.
		if err := migrateBaselineHIBPLifecycle(ctx, pool, graph.lifecycle, graph.hibpLifecycle); err != nil {
			t.Fatal("managed HIBP migrations rejected", err)
		}
	}
	// The Reference migrations still accept the natively extended ledger.
	if err := migrateBaselineWithRequest(ctx, graph.stores, directory, migrationRequestName(o), syncDirectory); err != nil {
		t.Fatal("Reference migrations rejected the native canonical outbox history", err)
	}
	if err := graph.features.Initialize(ctx); err != nil || !graph.server.Readiness(ctx).Ready {
		t.Fatal("lifecycle graph could not initialize", err)
	}
	lifetime, cancel := context.WithCancel(ctx)
	defer cancel()
	completed := make(chan error, 1)
	go func() { completed <- serveBaselineOnListener(lifetime, graph, o, secrets, io.Discard, listener) }()
	defer func() {
		cancel()
		select {
		case err := <-completed:
			if err != nil {
				t.Error("command shutdown failed")
			}
		case <-time.After(6 * time.Second):
			t.Error("owned command goroutines did not drain")
		}
	}()
	// A full walkthrough signs up, resets and changes a password over HTTPS;
	// the later steps only need the signup walkthrough.
	walkthrough := func(full bool) error {
		var output bytes.Buffer
		walk := o
		walk.operation = "exercise"
		walk.passwordReset, walk.passwordChange = full, full
		if err := exerciseBaseline(ctx, walk, secrets, &output); err != nil {
			return err
		}
		if !strings.Contains(output.String(), "original session denied") {
			return errors.New("walkthrough did not complete")
		}
		return nil
	}
	exercise := func() error { return walkthrough(false) }
	// Every recorded HIBP query names the lifecycle risk policy at its native
	// version. Signup, reset or change screening outside the lifecycle would
	// record its own command policy version instead.
	recorded := func(minimum int) {
		t.Helper()
		store, err := auditpg.New(pool.Raw(), auditpg.Config{})
		if err != nil {
			t.Fatal(err)
		}
		tenant, _ := audit.Tenant(baselineTenant)
		query, err := audit.NewQuery(audit.QueryInput{Tenant: tenant, Action: "identity.hibp.query_range", Limit: 64})
		if err != nil {
			t.Fatal(err)
		}
		page, err := store.Query(ctx, query)
		if err != nil || len(page.Records) < minimum {
			t.Fatal("HIBP queries were not recorded", len(page.Records), err)
		}
		for _, record := range page.Records {
			if policy := record.Policy(); policy.PolicyID != baselineHIBPPolicyID || policy.Version != "3" {
				t.Fatal("HIBP query recorded outside the lifecycle risk policy", policy.PolicyID, policy.Version)
			}
		}
	}
	setTenant := func(enabled bool) {
		t.Helper()
		if _, err := connection.Exec(ctx, `UPDATE identity.tenant_authorities SET enabled=$2,version=version+1 WHERE tenant_id=$1`, baselineTenant, enabled); err != nil {
			t.Fatal(err)
		}
	}

	screen := func(version, text string) (risk.Signal, error) {
		t.Helper()
		candidate, err := primitive.NewSecret([]byte(text))
		if err != nil {
			t.Fatal(err)
		}
		defer candidate.Destroy()
		command, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		r := baselineHIBPRequest("identity.password.signup", "identity.password.signup", "password-screening", "identity.password.signup", baselineTenant, command, command, audit.ActorInput{Kind: audit.ActorSystem, ID: baselineActor}, identity.PreAuthTransactionID(command), baselineHIBPPolicyID, candidate)
		if version == "" {
			return graph.lifecycle.Assess(ctx, r)
		}
		r.PolicyVersion = version
		return graph.lifecycle.Screening.Assess(ctx, r)
	}
	if signal, err := screen("", "synthetic-direct-lifecycle-screen"); err != nil || signal.State != risk.SignalClean {
		t.Fatal("direct lifecycle screening failed", err)
	}
	if full {
		if err := walkthrough(true); err != nil || calls.Load() < 3 {
			t.Fatal("lifecycle signup, reset and change walkthrough did not complete through the provider", calls.Load(), err)
		}
		recorded(3)
		return
	}
	if err := exercise(); err != nil || calls.Load() == 0 {
		t.Fatal("lifecycle signup walkthrough did not complete through the provider", err)
	}
	recorded(1)
	enabled := calls.Load()
	setTenant(false)
	if err := exercise(); err == nil {
		t.Fatal("disabled tenant completed a password walkthrough")
	}
	if calls.Load() != enabled {
		t.Fatal("disabled tenant reached the HIBP provider")
	}
	setTenant(true)
	if err := exercise(); err != nil || calls.Load() <= enabled {
		t.Fatal("restored tenant walkthrough did not screen and complete", err)
	}

	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	change, err := graph.lifecycle.Configuration.Prepare(ctx, id, 1)
	if err != nil {
		t.Fatal(err)
	}
	if result, err := graph.lifecycle.Configuration.Execute(ctx, change); err != nil || result.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("native configuration change did not commit", err)
	}
	current, err := graph.lifecycle.Configuration.CurrentConfiguration(ctx)
	if err != nil || current.Binding().Version() != baselineHIBPNext {
		t.Fatal("native configuration did not move to the next Client", err)
	}
	before := calls.Load()
	if err := exercise(); err != nil || calls.Load() <= before {
		t.Fatal("walkthrough after the configuration change did not screen through the next Client", err)
	}
	recorded(4)
	if signal, err := screen(baselineHIBPCurrent, "synthetic-retired-client-candidate"); err == nil || signal != (risk.Signal{}) {
		t.Fatal("retired provider Client still screened")
	}
}
