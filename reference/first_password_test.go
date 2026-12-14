package reference

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
	otppg "github.com/faustbrian/go-identity/otp/postgres"
	"github.com/faustbrian/go-identity/password"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
)

func TestFirstPasswordPoliciesRetainIndependentSelectedRevisions(t *testing.T) {
	counters, _ := routerPolicy(t)
	authority := &serverNoCallPolicy{marker: 1}
	policy := kernel.CommandQueryPolicy{Authorization: authority, PolicyVersion: 9}
	configuration := func() StoreConfiguration {
		c := StoreConfiguration{OTP: &OTPSendConfiguration{PolicyVersion: 7}, FirstPassword: &FirstPasswordConfiguration{}}
		c.OTP.RequestKeys.Policy = policy
		p := c.FirstPassword
		admission, query := policy, policy
		p.Native.Coordinator.AdmissionPolicy, p.Native.Coordinator.QueryPolicy = &admission, &query
		p.RequestKeys.Policy, p.Keyed.RequestKeys.Policy = policy, policy
		c.Velocity.Native.Policy = counters
		p.Counters.PolicyVersion = 3
		p.Counters.CommandCounters = &risk.CommandCounterPolicyConfig{Policy: counters}
		return c
	}
	if !firstPasswordPoliciesMatch(configuration()) {
		t.Fatal("selected first-password graph conflated original Send, action and counter revisions")
	}
	for name, mutate := range map[string]func(*StoreConfiguration){
		"action revision":   func(c *StoreConfiguration) { c.FirstPassword.Native.Coordinator.AdmissionPolicy.PolicyVersion = 7 },
		"query revision":    func(c *StoreConfiguration) { c.FirstPassword.Native.Coordinator.QueryPolicy.PolicyVersion = 7 },
		"Send key revision": func(c *StoreConfiguration) { c.FirstPassword.RequestKeys.Policy.PolicyVersion = 7 },
		"Set key revision":  func(c *StoreConfiguration) { c.FirstPassword.Keyed.RequestKeys.Policy.PolicyVersion = 7 },
		"foreign authorizer": func(c *StoreConfiguration) {
			c.FirstPassword.Native.Coordinator.QueryPolicy.Authorization = &serverNoCallPolicy{marker: 2}
		},
		"absent query":          func(c *StoreConfiguration) { c.FirstPassword.Native.Coordinator.QueryPolicy = nil },
		"counter revision":      func(c *StoreConfiguration) { c.FirstPassword.Counters.PolicyVersion = 9 },
		"foreign counter owner": func(c *StoreConfiguration) { c.FirstPassword.Counters.CommandCounters.Policy = risk.Policy{} },
		"absent counter owner":  func(c *StoreConfiguration) { c.FirstPassword.Counters.CommandCounters = nil },
	} {
		t.Run(name, func(t *testing.T) {
			c := configuration()
			mutate(&c)
			if firstPasswordPoliciesMatch(c) {
				t.Fatal("first-password selection accepted mismatched native policy authority")
			}
		})
	}
}

func TestFirstPasswordSelectionAndLifetime(t *testing.T) {
	if owner, err := composeFirstPassword(StoreConfiguration{}, ReferenceDependencies{}, otppg.SendConfig{}, nil); err != nil || owner != nil {
		t.Fatal("unselected first-password graph acquired runtime authority")
	}
	if owner, err := composeFirstPassword(StoreConfiguration{FirstPassword: &FirstPasswordConfiguration{}}, ReferenceDependencies{}, otppg.SendConfig{}, nil); err == nil || owner != nil {
		t.Fatal("first-password selection accepted missing physical/native dependencies")
	}
	for _, features := range []FeatureSet{{}, {state: &storeState{features: &featureState{composed: true}}}} {
		if owner, err := features.FirstPassword(); err == nil || owner != nil {
			t.Fatal("unselected graph exposed a first-password workflow")
		}
	}
	lifetime, cancel := context.WithCancel(t.Context())
	defer cancel()
	drained := make(chan struct{})
	close(drained)
	state := &storeState{lifetime: lifetime, cancel: cancel, drained: drained, tenants: map[string]*tenantRecovery{"selected": {}}, features: &featureState{composed: true, timeout: time.Second, firstPassword: &firstPasswordState{issuer: &otppg.FirstPasswordIssuer{}, keyed: &passwordpg.KeyedFirstPasswordService{}}}}
	owner, err := (FeatureSet{state: state}).FirstPassword()
	if err != nil {
		t.Fatal("cannot obtain explicitly selected guarded first-password handle", err)
	}
	deny := func(ctx context.Context, tenant identity.TenantID, expected error) {
		t.Helper()
		if _, err := owner.Send(ctx, otp.SendRequest{TenantID: tenant}); !errors.Is(err, expected) {
			t.Fatal("first-password Send crossed graph lifetime or tenant admission", err)
		}
		if _, err := owner.Set(ctx, passwordpg.KeyedFirstPasswordRequest{TenantID: tenant}); !errors.Is(err, expected) {
			t.Fatal("first-password Set crossed graph lifetime or tenant admission", err)
		}
		if _, err := owner.Recover(ctx, identity.RecoveryQuery{TenantID: tenant}, authorization.DecisionContext{}); !errors.Is(err, expected) {
			t.Fatal("first-password Recover crossed graph lifetime or tenant admission", err)
		}
		if got, err := owner.SetFirstPassword(ctx, password.KeyedFirstPasswordRequest{TenantID: tenant}); got != (password.KeyedFirstPasswordResult{}) || !errors.Is(err, expected) {
			t.Fatal("the portable Set bypassed native lifetime or tenant admission", err)
		}
		if got, err := owner.RecoverFirstPassword(ctx, identity.RecoveryQuery{TenantID: tenant}, authorization.DecisionContext{}); got != (password.KeyedFirstPasswordResult{}) || !errors.Is(err, expected) {
			t.Fatal("the portable Recover bypassed native lifetime or tenant admission", err)
		}
		if state.active != 0 {
			t.Fatal("first-password call leaked graph admission")
		}
	}
	unavailable := identity.UnavailableError{}
	deny(t.Context(), "selected", unavailable)
	deny(t.Context(), "foreign", unavailable)
	state.features.ready = true
	deny(t.Context(), "foreign", unavailable)
	cancelled, stop := context.WithCancel(t.Context())
	stop()
	deny(cancelled, "selected", context.Canceled)
	state.closed = true
	cancel()
	deny(t.Context(), "selected", unavailable)
}

func TestFirstPasswordConfigurationAndHandleRedactCustody(t *testing.T) {
	for _, value := range []any{FirstPasswordConfiguration{RetainedTokenKeys: map[uint32][]byte{11: []byte("synthetic-private-key")}}, &FirstPasswordService{}} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
			text := fmt.Sprintf(verb, value)
			if !strings.Contains(text, "redacted") || strings.Contains(text, "private") {
				t.Fatal("first-password diagnostics traversed retained custody")
			}
		}
		if wire, err := json.Marshal(value); err == nil || len(wire) != 0 {
			t.Fatal("first-password JSON exported runtime custody")
		}
		if value, ok := value.(interface{ MarshalText() ([]byte, error) }); ok {
			if wire, err := value.MarshalText(); err == nil || len(wire) != 0 {
				t.Fatal("first-password text exported runtime custody")
			}
		}
	}
}

func TestFirstPasswordMaterialHistoryIsNativeOptionalAndNonDuplicating(t *testing.T) {
	stores := StoreSet{state: &storeState{features: &featureState{}}}
	if histories, err := stores.firstPasswordMigrationCatalog(t.Context(), nil); err != nil || len(histories) != 0 {
		t.Fatal("unselected first-password graph added material history")
	}
	stores.state.features.firstPassword = &firstPasswordState{}
	selected, err := stores.firstPasswordMigrationCatalog(t.Context(), nil)
	if err != nil || len(selected) != 1 || selected[0].namespace != "identity_password" {
		t.Fatal("selected first-password graph omitted original password material history", err)
	}
	native, err := (passwordpg.MigrationSource{}).Load(t.Context())
	if err != nil || len(selected[0].history) != len(native) {
		t.Fatal("selected first-password material history differs from native source", err)
	}
	for i, step := range native {
		if selected[0].history[i].Checksum() != step.Checksum() || selected[0].history[i].Name() != step.Name() || selected[0].history[i].Version() != step.Version() {
			t.Fatal("first-password composition rewrote native material history")
		}
	}
	again, err := stores.firstPasswordMigrationCatalog(t.Context(), selected)
	if err != nil || len(again) != len(selected) || &again[0] != &selected[0] {
		t.Fatal("first-password selection replaced or duplicated already-owned material history", err)
	}
}
