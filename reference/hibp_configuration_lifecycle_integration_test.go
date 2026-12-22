//go:build integration

package reference_test

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	clock "github.com/faustbrian/go-clock"
	httpclient "github.com/faustbrian/go-http-client/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	reference "github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/risk/hibp"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	password "github.com/faustbrian/go-password/v2"
	database "github.com/faustbrian/go-postgres"
	identityoutbox "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

// This observes actual loopback TLS request lifetime through body close. It
// neither substitutes responses nor reads/logs candidate or provider data.
type hibpConfigurationWire struct {
	next            http.RoundTripper
	active, maximum atomic.Int32
}
type hibpConfigurationBody struct {
	io.ReadCloser
	once sync.Once
	wire *hibpConfigurationWire
}

func (b *hibpConfigurationBody) Close() error {
	err := b.ReadCloser.Close()
	b.once.Do(func() { b.wire.active.Add(-1) })
	return err
}
func (w *hibpConfigurationWire) RoundTrip(r *http.Request) (*http.Response, error) {
	n := w.active.Add(1)
	for {
		prior := w.maximum.Load()
		if n <= prior || w.maximum.CompareAndSwap(prior, n) {
			break
		}
	}
	response, err := w.next.RoundTrip(r)
	if err != nil || response == nil || response.Body == nil {
		w.active.Add(-1)
		return response, err
	}
	response.Body = &hibpConfigurationBody{ReadCloser: response.Body, wire: w}
	return response, nil
}

func hibpConfigurationProfile(scope authority.AuthorityScope, version string) riskpg.HIBPCacheResetAuthorityConfig {
	return riskpg.HIBPCacheResetAuthorityConfig{Schema: "hibp_cache", ConfigurationVersion: version, PolicyID: "AwMDAwMDAwMDAwMDAwMDAw", AuthorityNamespace: scope.PolicyNamespace, ProfileID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: identity.TenantID(scope.TenantID), PolicyVersion: 3, MaximumDuration: time.Second}
}

func hibpConfigurationReset(t *testing.T, pool *database.Pool, scope authority.AuthorityScope, version string) *riskpg.HIBPCacheResetExecutor {
	t.Helper()
	cfg := hibpConfigurationProfile(scope, version)
	a, err := riskpg.NewHIBPCacheResetAuthority(cfg)
	if err != nil {
		t.Fatal(err)
	}
	caller := authorization.DecisionContext{PolicyRevision: 3, Request: authorization.Request{Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: scope.SubjectID}, Tenant: scope.TenantID, Action: authorization.Action(identity.HIBPCacheResetOperation().OperationID), Resource: authorization.Resource{Type: kernel.HIBPConfigurationResource, ID: authorization.ResourceID(cfg.ProfileID)}}}
	policy := &kernel.CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 3, Authorization: hibpCacheControlPolicy{caller}}
	audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		t.Fatal(err)
	}
	writer, err := identityoutbox.NewContributor()
	if err != nil {
		t.Fatal(err)
	}
	exec, err := riskpg.NewHIBPCacheResetExecutor(riskpg.HIBPCacheResetExecutorConfig{Pool: pool, Authority: a, Audit: audits, Lifecycle: writer, Caller: caller, RetentionPolicyVersion: 1, Coordinator: kernel.CoordinatorConfig{MaximumDuration: 2 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}, QueryPolicy: policy, AdmissionPolicy: policy}})
	if err != nil {
		t.Fatal(err)
	}
	return exec
}

// hibpGlobalAuthorityID is the fixture deployment's kernel directory authority.
const hibpGlobalAuthorityID = "hibp-deployment"

func hibpConfigurationControl(t *testing.T, ctx context.Context, pool *database.Pool, scope authority.AuthorityScope, current, next hibp.ConfigurationBinding) *riskpg.HIBPConfigurationChangeExecutor {
	t.Helper()
	cfg := riskpg.HIBPConfigurationChangeConfig{Profile: hibpConfigurationProfile(scope, current.Version()), Current: current, Next: next, ConfigurationGeneration: 1}
	// Only the directory step: the fixture already installed the kernel base.
	directory, err := kernel.DirectoryAuthorityMigrationSource{Base: kernel.MigrationSource{}, Version: 69, GlobalAuthorityID: hibpGlobalAuthorityID, TenantIDs: []identity.TenantID{cfg.Profile.TenantID}}.Load(ctx)
	if err != nil || len(directory) == 0 || directory[len(directory)-1].Version() != 69 {
		t.Fatal("directory authority migration unavailable", err)
	}
	if _, err := pool.Raw().Exec(ctx, directory[len(directory)-1].UpSQL()); err != nil {
		t.Fatal("directory authority migration", err)
	}
	for _, source := range []migrations.Source{riskpg.HIBPConfigurationMigrationSource{Schema: cfg.Profile.Schema, Version: 70}, riskpg.HIBPConfigurationEnrollmentSource{Config: cfg, ExpectedRevision: 1, Version: 74}} {
		list, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, migration := range list {
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(ctx, migration.UpSQL()); err != nil {
				_ = tx.Rollback(ctx)
				t.Fatal("selected configuration schema/enrollment", migration.Name(), err)
			}
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
		}
	}
	a, err := riskpg.NewHIBPConfigurationChangeAuthority(cfg)
	if err != nil {
		t.Fatal(err)
	}
	caller := authorization.DecisionContext{PolicyRevision: 3, Request: authorization.Request{Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: scope.SubjectID}, Tenant: scope.TenantID, Action: authorization.Action(identity.HIBPConfigurationChangeOperation().OperationID), Resource: authorization.Resource{Type: kernel.HIBPConfigurationResource, ID: authorization.ResourceID(cfg.Profile.ProfileID)}}}
	policy := &kernel.CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 3, Authorization: hibpCacheControlPolicy{caller}}
	audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		t.Fatal(err)
	}
	writer, err := identityoutbox.NewContributor()
	if err != nil {
		t.Fatal(err)
	}
	exec, err := riskpg.NewHIBPConfigurationChangeExecutor(riskpg.HIBPConfigurationChangeExecutorConfig{Pool: pool, Authority: a, Audit: audits, Lifecycle: writer, Caller: caller, RetentionPolicyVersion: 1, GlobalAuthorityID: hibpGlobalAuthorityID, Coordinator: kernel.CoordinatorConfig{MaximumDuration: 2 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}, QueryPolicy: policy, AdmissionPolicy: policy}})
	if err != nil {
		t.Fatal(err)
	}
	return exec
}

func TestHIBPConfigurationNativeTLSCurrentOldForeignAndBoundedHandoff(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	reset, pool, scope := hibpCacheControlFixture(t, ctx)
	oldTexts := make([]string, 8)
	for i := range oldTexts {
		oldTexts[i] = strings.Repeat("x", 77) + fmt.Sprintf("%03d", i)
	}
	nextTexts := []string{"managed-next-short-a", "managed-next-short-b"}
	// SHA-1 is used only for the documented synthetic HIBP fixture routing.
	// Require distinct prefixes so this test measures outbound concurrency, not
	// intentional same-prefix coalescing. No hash material is logged or exposed.
	prefix := func(text string) string {
		sum := sha1.Sum([]byte(text))
		return "/range/" + strings.ToUpper(hex.EncodeToString(sum[:]))[:5]
	}
	seen := map[string]bool{}
	for _, text := range append(append([]string(nil), oldTexts...), nextTexts...) {
		p := prefix(text)
		if seen[p] {
			t.Fatal("synthetic fixture coalesces prefixes")
		}
		seen[p] = true
	}
	var committed atomic.Bool
	startedOld, startedNext := make(chan struct{}, 8), make(chan struct{}, 2)
	releaseOne, releaseOld, releaseNext := make(chan struct{}), make(chan struct{}), make(chan struct{})
	finishOne, finishOld, finishNext := sync.OnceFunc(func() { close(releaseOne) }), sync.OnceFunc(func() { close(releaseOld) }), sync.OnceFunc(func() { close(releaseNext) })
	t.Cleanup(func() { finishOne(); finishOld(); finishNext() })
	transport, _, sink, cfg := configuredHIBPFixture(t, func(w http.ResponseWriter, r *http.Request) {
		if !committed.Load() {
			startedOld <- struct{}{}
			release := releaseOld
			if r.URL.Path == prefix(oldTexts[0]) {
				release = releaseOne
			}
			select {
			case <-release:
			case <-r.Context().Done():
				return
			case <-ctx.Done():
				return
			}
		} else {
			startedNext <- struct{}{}
			select {
			case <-releaseNext:
			case <-r.Context().Done():
				return
			case <-ctx.Done():
				return
			}
		}
		fmt.Fprint(w, "00000000000000000000000000000000000:0\r\n")
	})
	wire := &hibpConfigurationWire{next: transport.HTTPClient().Transport}
	observed, err := httpclient.New(httpclient.Config{Transport: wire})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = observed.Close() })
	old, err := reference.NewHIBPCacheScreening(ctx, cfg, observed, clock.System{}, configuredHIBPPolicy(t, 24*time.Hour), reset)
	if err != nil {
		t.Fatal(err)
	}
	nextCfg := cfg
	nextCfg.PolicyVersion = "configured-v2"
	nextCfg.MaxCandidateBytes = 64
	nextReset := hibpConfigurationReset(t, pool, scope, nextCfg.PolicyVersion)
	next, err := reference.NewHIBPCacheScreening(ctx, nextCfg, observed, clock.System{}, configuredHIBPPolicy(t, 24*time.Hour), nextReset)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, done := context.WithTimeout(context.Background(), time.Second)
		defer done()
		if err := old.Close(cleanup); err != nil {
			t.Error(err)
		}
		if err := next.Close(cleanup); err != nil {
			t.Error(err)
		}
	})
	control := hibpConfigurationControl(t, ctx, pool, scope, old.ConfigurationBinding(), next.ConfigurationBinding())
	oldManaged, err := reference.NewHIBPConfigurationScreening(old, next, control)
	if err != nil {
		t.Fatal(err)
	}
	nextManaged := oldManaged
	foreignCfg := nextCfg
	foreignCfg.MaxCandidateBytes = 96
	foreign, err := reference.NewHIBPCacheScreening(ctx, foreignCfg, observed, clock.System{}, configuredHIBPPolicy(t, 24*time.Hour), nextReset)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, done := context.WithTimeout(context.Background(), time.Second)
		defer done()
		_ = foreign.Close(cleanup)
	})
	if wrong, err := reference.NewHIBPConfigurationScreening(old, foreign, control); err == nil || wrong != nil {
		t.Fatal("relabeled foreign actual settings admitted")
	}
	if wrong, err := reference.NewHIBPConfigurationScreening(next, old, control); err == nil || wrong != nil {
		t.Fatal("swapped actual Client pair admitted")
	}
	var candidates []password.Secret
	t.Cleanup(func() {
		for _, candidate := range candidates {
			candidate.Destroy()
		}
	})
	request := func(text, version string) hibp.CheckRequest {
		r := configuredHIBPRequest(t)
		r.TenantID = identity.TenantID(scope.TenantID)
		r.PolicyVersion = version
		secret, err := password.NewSecret([]byte(text))
		if err != nil {
			t.Fatal(err)
		}
		candidates = append(candidates, secret)
		r.Candidate = secret
		return r
	}
	if _, err := nextManaged.Assess(ctx, request(nextTexts[0], nextCfg.PolicyVersion)); err == nil || wire.active.Load() != 0 {
		t.Fatal("uncommitted target reached provider/cache")
	}
	type result struct {
		index  int
		signal risk.Signal
		err    error
	}
	oldDone, nextDone := make(chan result, 8), make(chan result, 2)
	oldJoined, nextJoined, oldStarted, nextStarted := 0, 0, 0, 0
	t.Cleanup(func() {
		finishOne()
		finishOld()
		finishNext()
		cancel()
		deadline := time.NewTimer(2 * time.Second)
		defer deadline.Stop()
		for oldJoined < oldStarted {
			select {
			case <-oldDone:
				oldJoined++
			case <-deadline.C:
				t.Error("old callers did not join")
				return
			}
		}
		for nextJoined < nextStarted {
			select {
			case <-nextDone:
				nextJoined++
			case <-deadline.C:
				t.Error("next callers did not join")
				return
			}
		}
	})
	for i, text := range oldTexts {
		r := request(text, cfg.PolicyVersion)
		oldStarted++
		go func() { signal, err := oldManaged.Assess(ctx, r); oldDone <- result{i, signal, err} }()
	}
	for range 8 {
		select {
		case <-startedOld:
		case <-ctx.Done():
			t.Fatal("actual old outbound profile did not fill")
		}
	}
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	command, err := control.Prepare(ctx, id, 1)
	if err != nil {
		t.Fatal(err)
	}
	if r, err := control.Execute(ctx, command); err != nil || r.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("genuine configuration transition", err)
	}
	committed.Store(true)
	finishOne()
	select {
	case r := <-oldDone:
		oldJoined++
		if r.index != 0 || r.err == nil || r.signal.State == risk.SignalClean {
			t.Fatal("completed old IO crossed native configuration fence")
		}
	case <-ctx.Done():
		t.Fatal("completed old caller did not join")
	}
	for i, text := range nextTexts {
		r := request(text, nextCfg.PolicyVersion)
		nextStarted++
		go func() { signal, err := nextManaged.Assess(ctx, r); nextDone <- result{i, signal, err} }()
	}
	for range 2 {
		select {
		case <-startedNext:
		case <-ctx.Done():
			t.Fatal("actual next provider did not start")
		}
	}
	finishNext()
	var first risk.Signal
	for range 2 {
		select {
		case r := <-nextDone:
			nextJoined++
			if r.err != nil || r.signal.State != risk.SignalClean {
				t.Fatal("actual next settings unavailable", r.err)
			}
			if r.index == 0 {
				first = r.signal
			}
		case <-ctx.Done():
			t.Fatal("next callers did not join")
		}
	}
	if wire.maximum.Load() > 8 {
		t.Fatal("configuration handoff exceeded configured per-process outbound bound", wire.maximum.Load())
	}
	finishOld()
	for oldJoined < 8 {
		select {
		case r := <-oldDone:
			oldJoined++
			if r.err == nil || r.signal.State == risk.SignalClean {
				t.Fatal("old Client remained usable")
			}
		case <-ctx.Done():
			t.Fatal("retired old callers did not join")
		}
	}
	sink.mu.Lock()
	beforeAudit := len(sink.records)
	sink.mu.Unlock()
	if _, err := oldManaged.Assess(ctx, request(oldTexts[0], cfg.PolicyVersion)); err == nil {
		t.Fatal("old cached settings remained current")
	}
	sink.mu.Lock()
	afterAudit := len(sink.records)
	sink.mu.Unlock()
	if beforeAudit != afterAudit {
		t.Fatal("old configuration reached observed cache before native denial")
	}
	if _, err := nextManaged.Assess(ctx, request(oldTexts[0], nextCfg.PolicyVersion)); err == nil {
		t.Fatal("actual lower MaxCandidateBytes was not applied")
	}
	current, err := nextManaged.Assess(ctx, request(nextTexts[0], nextCfg.PolicyVersion))
	if err != nil || current.State != risk.SignalClean || !current.ObservedAt.Equal(first.ObservedAt) {
		t.Fatal("cached next evidence renewed provider freshness", err)
	}
	foreignRequest := request(nextTexts[0], nextCfg.PolicyVersion)
	foreignRequest.TenantID = "AwMDAwMDAwMDAwMDAwMDAw"
	if _, err := nextManaged.Assess(ctx, foreignRequest); err == nil {
		t.Fatal("foreign tenant screened through selected configuration")
	}
}
