package reference

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

type selectionOnlyBreakGlassConsumePolicy struct{}

func (*selectionOnlyBreakGlassConsumePolicy) Decide(context.Context, authorization.DecisionContext) (authorization.Decision, error) {
	panic("configuration selection must not evaluate policy")
}

func breakGlassConsumeSelection(t *testing.T) StoreConfiguration {
	t.Helper()
	c := referenceRequiredSSOFixture()
	browser, err := session.NewDigestKey(31, bytes.Repeat([]byte{231}, 32))
	if err != nil {
		t.Fatal(err)
	}
	recovery, err := session.NewDigestKey(32, bytes.Repeat([]byte{232}, 32))
	if err != nil {
		t.Fatal(err)
	}
	csrf, err := session.NewCSRFKey(33, bytes.Repeat([]byte{233}, 32))
	if err != nil {
		t.Fatal(err)
	}
	c.SSOBreakGlassConsume = &SSOBreakGlassConsumeConfiguration{
		TenantID: "tenant-a", OrganizationID: "org-a", Origin: "https://recovery.example.invalid", ActorID: "recovery-service", PolicyID: "recovery",
		Authorization: &selectionOnlyBreakGlassConsumePolicy{}, RecoveryIssuer: capabilitypg.IssuerConfig{Audience: "identity.sso.break-glass"},
		BrowserLookupKeys: map[uint32]session.DigestKey{31: browser}, BrowserLookupKeyVersion: 31, RecoveryLookupKey: recovery, RecoveryCSRFKey: csrf,
	}
	return c
}

func TestSSOBreakGlassConsumeSelectionRejectsIncompleteOrSharedAuthority(t *testing.T) {
	if selected, err := composeSSOBreakGlassConsume(StoreConfiguration{}, ReferenceDependencies{}); err != nil || selected != nil {
		t.Fatal("default composition selected recovery authority", err)
	}
	if err := validateSSOBreakGlassConsumeSelection(breakGlassConsumeSelection(t)); err != nil {
		t.Fatal("independent complete selection was rejected", err)
	}
	for name, mutate := range map[string]func(*StoreConfiguration){
		"missing native session":     func(c *StoreConfiguration) { c.Session = nil },
		"missing coordinator":        func(c *StoreConfiguration) { c.OTP = nil },
		"unguarded password profile": func(c *StoreConfiguration) { c.PasswordSignin.Native.SigninPolicy = nil },
		"non-HTTPS origin":           func(c *StoreConfiguration) { c.SSOBreakGlassConsume.Origin = "http://recovery.example.invalid" },
		"audience confusion":         func(c *StoreConfiguration) { c.SSOBreakGlassConsume.RecoveryIssuer.Audience = "identity.password" },
		"missing active browser key": func(c *StoreConfiguration) { c.SSOBreakGlassConsume.BrowserLookupKeyVersion++ },
		"mismatched browser key version": func(c *StoreConfiguration) {
			c.SSOBreakGlassConsume.BrowserLookupKeys[30] = c.SSOBreakGlassConsume.BrowserLookupKeys[31]
		},
		"shared browser recovery key": func(c *StoreConfiguration) {
			c.SSOBreakGlassConsume.RecoveryLookupKey = c.SSOBreakGlassConsume.BrowserLookupKeys[31]
		},
		"shared ordinary browser key": func(c *StoreConfiguration) {
			c.Session.Native.Validation.LookupKeys = []session.DigestKey{c.SSOBreakGlassConsume.BrowserLookupKeys[31]}
		},
		"shared ordinary recovery key": func(c *StoreConfiguration) {
			c.Session.Native.Validation.LookupKeys = []session.DigestKey{c.SSOBreakGlassConsume.RecoveryLookupKey}
		},
		"shared ordinary CSRF key": func(c *StoreConfiguration) {
			c.Session.CSRFKeys = []session.CSRFKey{c.SSOBreakGlassConsume.RecoveryCSRFKey}
		},
		"typed nil authorization": func(c *StoreConfiguration) {
			var policy *selectionOnlyBreakGlassConsumePolicy
			c.SSOBreakGlassConsume.Authorization = policy
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := breakGlassConsumeSelection(t)
			mutate(&c)
			if err := validateSSOBreakGlassConsumeSelection(c); err == nil {
				t.Fatal("incomplete or shared recovery authority was selected")
			}
		})
	}
	if owner, err := composeSSOBreakGlassConsume(breakGlassConsumeSelection(t), ReferenceDependencies{}); err == nil || owner != nil {
		t.Fatal("selection substituted missing genuine native persistence")
	}
}

func TestSSOBreakGlassConsumeRequiresSelectedActiveGraph(t *testing.T) {
	for _, features := range []FeatureSet{{}, {state: &storeState{features: &featureState{composed: true}}}} {
		if owner, err := features.SSOBreakGlassConsume(); err == nil || owner != nil {
			t.Fatal("unselected graph exposed original grant consumption")
		}
	}
	state := breakGlassConsumeGuardState()
	defer state.cancel()
	owner, err := (FeatureSet{state: state}).SSOBreakGlassConsume()
	if err != nil {
		t.Fatal(err)
	}
	for _, ready := range []bool{false, true} {
		state.features.ready = ready
		for _, call := range []func() error{
			func() error {
				_, err := owner.BeginBreakGlassRecovery(t.Context(), ssopg.BreakGlassBeginRequest{TenantID: "tenant-a", OrganizationID: "org-a"})
				return err
			},
			func() error {
				_, err := owner.BreakGlassConsume(t.Context(), ssopg.BreakGlassConsumeRequest{TenantID: "tenant-a", OrganizationID: "org-a"})
				return err
			},
			func() error {
				_, err := owner.RecoverBreakGlassConsume(t.Context(), identity.RecoveryQuery{TenantID: "tenant-a", RecordID: "org-a"}, authorization.DecisionContext{})
				return err
			},
		} {
			if call() == nil || state.active != 0 {
				t.Fatal("inactive or absent actual native owner granted or retained work")
			}
		}
	}
	state.closed = true
	if _, err := (FeatureSet{state: state}).SSOBreakGlassConsume(); err == nil {
		t.Fatal("closed graph exposed original grant consumption")
	}
	var zero SSOBreakGlassConsumeService
	if _, err := zero.BreakGlassConsume(t.Context(), ssopg.BreakGlassConsumeRequest{}); err == nil {
		t.Fatal("zero handle granted consumption")
	}
	if _, err := json.Marshal(owner); !errors.Is(err, sso.ErrSensitiveSerialization) || fmt.Sprintf("%#v", owner) != "reference.SSOBreakGlassConsumeService(redacted)" {
		t.Fatal("handle disclosed retained graph")
	}
}

func breakGlassConsumeGuardState() *storeState {
	lifetime, cancel := context.WithCancel(context.Background())
	return &storeState{lifetime: lifetime, cancel: cancel, tenants: map[string]*tenantRecovery{"tenant-a": {}},
		features: &featureState{composed: true, ready: true, timeout: time.Second,
			ssoBreakGlassConsume: &ssoBreakGlassConsumeState{scope: SSOBreakGlassConsumeConfiguration{TenantID: "tenant-a", OrganizationID: "org-a"}}}}
}

func TestSSOBreakGlassDisclosureDoesNotRenewOrOutliveCustody(t *testing.T) {
	for _, scenario := range []string{"original canceled", "original deadline elapsed", "graph closed", "uninitialized", "foreign tenant"} {
		t.Run(scenario, func(t *testing.T) {
			state := breakGlassConsumeGuardState()
			defer state.cancel()
			parent, cancel := context.WithCancel(t.Context())
			defer cancel()
			d := &ssoBreakGlassDisclosure{state: state, tenant: "tenant-a", original: parent, deadline: time.Now().Add(time.Second)}
			switch scenario {
			case "original canceled":
				cancel()
			case "original deadline elapsed":
				d.deadline = time.Now().Add(-time.Second)
			case "graph closed":
				state.closed = true
			case "uninitialized":
				state.features.ready = false
			case "foreign tenant":
				d.tenant = "foreign"
			}
			ctx, done, err := d.enter(t.Context())
			if err == nil {
				done()
				t.Fatal("disclosure escaped original graph, tenant, cancellation or deadline", ctx)
			}
			if state.active != 0 {
				t.Fatal("rejected disclosure retained graph work")
			}
		})
	}
	state := breakGlassConsumeGuardState()
	defer state.cancel()
	originalDeadline := time.Now().Add(400 * time.Millisecond)
	d := &ssoBreakGlassDisclosure{state: state, tenant: "tenant-a", original: t.Context(), deadline: originalDeadline}
	ctx, done, err := d.enter(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	deadline, ok := ctx.Deadline()
	if !ok || !deadline.Equal(originalDeadline) || state.active != 1 {
		t.Fatal("reveal received a renewed deadline or untracked graph lifetime")
	}
	done()
	if _, _, err := d.enter(t.Context()); !errors.Is(err, sso.ErrConflict) {
		t.Fatal("disclosure permitted a second reveal", err)
	}
	var zero SSOBreakGlassConsumeResult
	if err := zero.Reveal(t.Context(), func(context.Context, session.Token, session.CSRFToken) error {
		t.Fatal("zero result revealed credentials")
		return nil
	}); err == nil {
		t.Fatal("zero result acquired disclosure")
	}
}

func TestSSOBreakGlassBeginDisclosureIsExclusiveAndFailureDoesNotRenew(t *testing.T) {
	for _, outcome := range []string{"success", "error", "panic"} {
		t.Run(outcome, func(t *testing.T) {
			state := breakGlassConsumeGuardState()
			defer state.cancel()
			token, err := session.NewToken(32)
			if err != nil {
				t.Fatal(err)
			}
			result := SSOBreakGlassBeginResult{delivery: &ssoBreakGlassBeginDelivery{
				guard:  ssoBreakGlassDisclosure{state: state, tenant: "tenant-a", original: t.Context(), deadline: time.Now().Add(time.Second)},
				native: session.PreAuthIssueResult{Token: token, Cookie: http.Cookie{Name: "__Host-identity_sso_recovery_flow", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, Path: "/"}},
			}}
			alias := result
			calls := 0
			err = result.Reveal(t.Context(), func(ctx context.Context, actual session.Token, cookie http.Cookie) error {
				calls++
				if actual != token || cookie.Name != "__Host-identity_sso_recovery_flow" || state.active != 1 || ctx.Err() != nil {
					t.Fatal("response did not receive tracked original cookie custody")
				}
				switch outcome {
				case "error":
					return errors.New("synthetic response failure")
				case "panic":
					panic("synthetic response panic")
				}
				return nil
			})
			if outcome == "success" && err != nil || outcome != "success" && !errors.Is(err, sso.ErrUnavailable) || state.active != 0 {
				t.Fatal("response outcome leaked failure detail or retained graph work", err)
			}
			if err := alias.Reveal(t.Context(), func(context.Context, session.Token, http.Cookie) error { calls++; return nil }); !errors.Is(err, sso.ErrConflict) || calls != 1 {
				t.Fatal("result alias regained consumed disclosure", err)
			}
		})
	}
	state := breakGlassConsumeGuardState()
	defer state.cancel()
	result := SSOBreakGlassBeginResult{delivery: &ssoBreakGlassBeginDelivery{guard: ssoBreakGlassDisclosure{state: state, tenant: "tenant-a", original: t.Context(), deadline: time.Now().Add(time.Second)}}}
	var calls atomic.Int32
	var finished sync.WaitGroup
	for range 8 {
		finished.Go(func() {
			_ = result.Reveal(t.Context(), func(context.Context, session.Token, http.Cookie) error { calls.Add(1); return nil })
		})
	}
	finished.Wait()
	if calls.Load() != 1 || state.active != 0 {
		t.Fatal("concurrent result copies duplicated disclosure or leaked active work")
	}
}
