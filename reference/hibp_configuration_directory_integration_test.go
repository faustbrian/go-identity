//go:build integration

package reference_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	audit "github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	clock "github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	reference "github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/risk/hibp"
	password "github.com/faustbrian/go-password/v2"
)

// The plain configuration screening wrapper must fence the whole native
// observation, including the kernel directory versions: a disable and restore,
// or a global epoch bump, during provider IO leaves the tenant enabled, so only
// those versions can deny. The UPDATEs stand in for the directory owner.
func TestHIBPConfigurationDirectoryCrossingReferencePostgresTLS(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	reset, pool, service := hibpCacheControlFixture(t, ctx)
	type gate struct{ started, release chan struct{} }
	var pending atomic.Pointer[gate]
	var calls atomic.Int32
	transport, _, _, cfg := configuredHIBPFixture(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if g := pending.Swap(nil); g != nil {
			close(g.started)
			select {
			case <-g.release:
			case <-r.Context().Done():
				return
			case <-ctx.Done():
				return
			}
		}
		fmt.Fprint(w, "00000000000000000000000000000000000:0\r\n")
	})
	sink, err := auditpg.New(pool.Raw(), auditpg.Config{})
	if err != nil {
		t.Fatal(err)
	}
	cfg.Observation.Delivery = audit.RecorderConfig{Sink: sink, Mode: audit.DeliveryFailClosed}
	old, err := reference.NewHIBPCacheScreening(ctx, cfg, transport, clock.System{}, configuredHIBPPolicy(t, 24*time.Hour), reset)
	if err != nil {
		t.Fatal(err)
	}
	nextCfg := cfg
	nextCfg.PolicyVersion = "configured-v2"
	nextCfg.MaxCandidateBytes = 64
	next, err := reference.NewHIBPCacheScreening(ctx, nextCfg, transport, clock.System{}, configuredHIBPPolicy(t, 24*time.Hour), hibpConfigurationReset(t, pool, service, nextCfg.PolicyVersion))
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
	control := hibpConfigurationControl(t, ctx, pool, service, old.ConfigurationBinding(), next.ConfigurationBinding())
	screening, err := reference.NewHIBPConfigurationScreening(old, next, control)
	if err != nil {
		t.Fatal(err)
	}
	request := func(text string) hibp.CheckRequest {
		r := configuredHIBPRequest(t)
		r.TenantID = identity.TenantID(service.TenantID)
		candidate, err := password.NewSecret([]byte(text))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(candidate.Destroy)
		r.Candidate = candidate
		return r
	}
	if signal, err := screening.Assess(ctx, request(configuredHIBPCandidate)); err != nil || signal.State != risk.SignalClean || calls.Load() != 1 {
		t.Fatal("enabled tenant denied", err)
	}
	tenantUpdate := func(enabled bool) func() error {
		return func() error {
			_, err := pool.Raw().Exec(ctx, `UPDATE identity.tenant_authorities SET enabled=`+strconv.FormatBool(enabled)+`,version=version+1 WHERE tenant_id=$1`, string(service.TenantID))
			return err
		}
	}
	for _, crossed := range []struct {
		name  string
		steps []func() error
	}{
		{"disable-restore", []func() error{tenantUpdate(false), tenantUpdate(true)}},
		{"global-epoch", []func() error{func() error {
			_, err := pool.Raw().Exec(ctx, `UPDATE identity.global_authorities SET version=version+1 WHERE authority_id=$1`, hibpGlobalAuthorityID)
			return err
		}}},
	} {
		g := &gate{started: make(chan struct{}), release: make(chan struct{})}
		pending.Store(g)
		type result struct {
			signal risk.Signal
			err    error
		}
		done := make(chan result, 1)
		r := request("synthetic-ref-directory-" + crossed.name)
		go func() { signal, err := screening.Assess(ctx, r); done <- result{signal, err} }()
		select {
		case <-g.started:
		case <-ctx.Done():
			t.Fatal("synthetic TLS provider did not start")
		}
		for _, step := range crossed.steps {
			if err := step(); err != nil {
				close(g.release)
				t.Fatal(err)
			}
		}
		close(g.release)
		select {
		case got := <-done:
			if !errors.Is(got.err, risk.ErrInvalidEvidenceExecution) || got.signal != (risk.Signal{}) {
				t.Fatal("directory version change during TLS IO returned usable evidence", crossed.name, got.err)
			}
		case <-ctx.Done():
			t.Fatal("directory crossing caller did not finish")
		}
	}
	if calls.Load() != 3 {
		t.Fatal("directory crossings did not each reach the provider once", calls.Load())
	}
	if err := tenantUpdate(false)(); err != nil {
		t.Fatal(err)
	}
	if signal, err := screening.Assess(ctx, request("synthetic-ref-directory-disabled")); !errors.As(err, &identity.ForbiddenError{}) || signal != (risk.Signal{}) || calls.Load() != 3 {
		t.Fatal("disabled tenant screened through the Reference wrapper", err)
	}
}
