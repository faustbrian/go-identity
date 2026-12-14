package reference

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	oauthpg "github.com/faustbrian/go-identity/oauth/postgres"
	"github.com/faustbrian/go-identity/password"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
)

func TestOAuthFirstPasswordSelectionRequiresActualSource(t *testing.T) {
	if owner, err := composeOAuthFirstPassword(StoreConfiguration{}, ReferenceDependencies{}, nil); err != nil || owner != nil {
		t.Fatal("unselected OAuth first-password graph acquired runtime authority")
	}
	configuration := func() StoreConfiguration {
		return StoreConfiguration{OAuthFirstPassword: &OAuthFirstPasswordConfiguration{}, SocialOAuth: &SocialOAuthConfiguration{Signin: &SocialOAuthSigninConfiguration{}},
			Session: &SessionConfiguration{}, OTP: &OTPSendConfiguration{}, PasswordSignin: &PasswordSigninConfiguration{}, PasswordSignup: &PasswordSignupConfiguration{}}
	}
	if err := validateOAuthFirstPasswordSelection(configuration()); err != nil {
		t.Fatal("selected Go workflow required HTTP or an unrelated password source", err)
	}
	for name, mutate := range map[string]func(*StoreConfiguration){
		"social owner":      func(c *StoreConfiguration) { c.SocialOAuth = nil },
		"native issuance":   func(c *StoreConfiguration) { c.SocialOAuth.Signin = nil },
		"session":           func(c *StoreConfiguration) { c.Session = nil },
		"native custody":    func(c *StoreConfiguration) { c.OTP = nil },
		"password store":    func(c *StoreConfiguration) { c.PasswordSignin = nil },
		"capability source": func(c *StoreConfiguration) { c.PasswordSignup = nil },
		"discovery":         func(c *StoreConfiguration) { c.ProviderDiscovery = &ProviderDiscoveryConfiguration{} },
		"workload":          func(c *StoreConfiguration) { c.OAuthWorkload = &OAuthWorkloadConfiguration{} },
		"passkey standalone": func(c *StoreConfiguration) {
			c.Passkey = &PasskeyConfiguration{Standalone: &PasskeyStandaloneConfiguration{}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := configuration()
			mutate(&c)
			if err := validateOAuthFirstPasswordSelection(c); err == nil {
				t.Fatal("incomplete or incompatible OAuth first-password selection was accepted")
			}
		})
	}
	if owner, err := composeOAuthFirstPassword(configuration(), ReferenceDependencies{}, nil); err == nil || owner != nil {
		t.Fatal("selected workflow accepted missing physical and native source owners")
	}
}

func TestOAuthFirstPasswordPoliciesRetainActualNativeOwners(t *testing.T) {
	counters, _ := routerPolicy(t)
	authority := &serverNoCallPolicy{marker: 1}
	policy := kernel.CommandQueryPolicy{Authorization: authority, PolicyVersion: 9}
	configuration := func() StoreConfiguration {
		c := StoreConfiguration{SocialOAuth: &SocialOAuthConfiguration{}, OAuthFirstPassword: &OAuthFirstPasswordConfiguration{}}
		admission, query := policy, policy
		c.SocialOAuth.Coordinator.AdmissionPolicy, c.SocialOAuth.Coordinator.QueryPolicy = &admission, &query
		c.OAuthFirstPassword.RequestKeys.Policy = policy
		c.Velocity.Native.Policy = counters
		c.OAuthFirstPassword.Counters.PolicyVersion = 3
		c.OAuthFirstPassword.Counters.CommandCounters = &risk.CommandCounterPolicyConfig{Policy: counters}
		return c
	}
	if !oauthFirstPasswordPoliciesMatch(configuration()) {
		t.Fatal("selected native first-password policy conflated command and counter revisions")
	}
	for name, mutate := range map[string]func(*StoreConfiguration){
		"query revision": func(c *StoreConfiguration) { c.SocialOAuth.Coordinator.QueryPolicy.PolicyVersion++ },
		"Set revision":   func(c *StoreConfiguration) { c.OAuthFirstPassword.RequestKeys.Policy.PolicyVersion++ },
		"foreign Set authorizer": func(c *StoreConfiguration) {
			c.OAuthFirstPassword.RequestKeys.Policy.Authorization = &serverNoCallPolicy{marker: 2}
		},
		"missing admission": func(c *StoreConfiguration) { c.SocialOAuth.Coordinator.AdmissionPolicy = nil },
		"missing query":     func(c *StoreConfiguration) { c.SocialOAuth.Coordinator.QueryPolicy = nil },
		"counter revision":  func(c *StoreConfiguration) { c.OAuthFirstPassword.Counters.PolicyVersion++ },
		"counter owner":     func(c *StoreConfiguration) { c.OAuthFirstPassword.Counters.CommandCounters.Policy = risk.Policy{} },
		"missing counters":  func(c *StoreConfiguration) { c.OAuthFirstPassword.Counters.CommandCounters = nil },
		"counter store":     func(c *StoreConfiguration) { c.OAuthFirstPassword.Counters.Schema = "unrelated" },
	} {
		t.Run(name, func(t *testing.T) {
			c := configuration()
			mutate(&c)
			if oauthFirstPasswordPoliciesMatch(c) {
				t.Fatal("OAuth first-password selection accepted an unrelated native policy owner")
			}
		})
	}
}

func TestOAuthFirstPasswordReauthenticationCountersKeepExistingPolicy(t *testing.T) {
	base, _ := routerPolicy(t)
	counter := &risk.CommandCounterPolicyConfig{Policy: base}
	configuration, err := oauthFirstPasswordReauthenticationCounters(riskpg.Config{PolicyVersion: 3, CommandCounters: counter})
	if err != nil || configuration.CommandCounters == counter || configuration.PolicyVersion != 3 || counter.Policy != base {
		t.Fatal("selected reauthentication did not preserve original counter ownership", err)
	}
	for _, action := range []risk.Action{"identity.oauth.reauthentication-start", "identity.oauth.reauthenticate"} {
		before, originalErr := base.Admit(action)
		selected, err := configuration.CommandCounters.Policy.Admit(action)
		if originalErr != nil || before.Preflight != risk.Deny || err != nil || selected.Profile.Phase != risk.ReserveWithCommand || selected.PolicyVersion != 3 {
			t.Fatal("reauthentication was not independently selected under the durable counter revision", action, err)
		}
	}
}

func TestOAuthFirstPasswordHandlePreservesGraphLifetime(t *testing.T) {
	for _, features := range []FeatureSet{{}, {state: &storeState{features: &featureState{composed: true}}}} {
		if owner, err := features.OAuthFirstPassword(); err == nil || owner != nil {
			t.Fatal("unselected graph exposed OAuth first-password")
		}
	}
	lifetime, cancel := context.WithCancel(t.Context())
	defer cancel()
	drained := make(chan struct{})
	close(drained)
	state := &storeState{lifetime: lifetime, cancel: cancel, drained: drained, tenants: map[string]*tenantRecovery{"selected": {}},
		features: &featureState{composed: true, timeout: time.Second, oauthFirstPassword: &oauthFirstPasswordState{producer: &oauthpg.ReauthenticationService{}, keyed: &passwordpg.KeyedOAuthFirstPasswordService{}}}}
	owner, err := (FeatureSet{state: state}).OAuthFirstPassword()
	if err != nil {
		t.Fatal("cannot obtain explicitly selected guarded OAuth first-password handle", err)
	}
	deny := func(ctx context.Context, tenant identity.TenantID, expected error) {
		t.Helper()
		if _, err := owner.Start(ctx, oauthpg.ReauthenticationStartRequest{TenantID: tenant}); !errors.Is(err, expected) {
			t.Fatal("OAuth start crossed graph admission", err)
		}
		if _, err := owner.Callback(ctx, oauthpg.ReauthenticationCallbackRequest{TenantID: tenant}); !errors.Is(err, expected) {
			t.Fatal("OAuth callback crossed graph admission", err)
		}
		if _, err := owner.RecoverReauthentication(ctx, identity.RecoveryQuery{TenantID: tenant}, authorization.DecisionContext{}); !errors.Is(err, expected) {
			t.Fatal("OAuth proof recovery crossed graph admission", err)
		}
		if _, err := owner.Set(ctx, password.KeyedOAuthFirstPasswordRequest{TenantID: tenant}); !errors.Is(err, expected) {
			t.Fatal("OAuth first-password Set crossed graph admission", err)
		}
		if _, err := owner.Recover(ctx, identity.RecoveryQuery{TenantID: tenant}, authorization.DecisionContext{}); !errors.Is(err, expected) {
			t.Fatal("OAuth first-password recovery crossed graph admission", err)
		}
		if state.active != 0 {
			t.Fatal("denied OAuth first-password call leaked graph admission")
		}
	}
	unavailable := identity.UnavailableError{}
	deny(t.Context(), "selected", unavailable)
	state.features.ready = true
	deny(t.Context(), "foreign", unavailable)
	cancelled, stop := context.WithCancel(t.Context())
	stop()
	deny(cancelled, "selected", context.Canceled)
	state.closed = true
	cancel()
	deny(t.Context(), "selected", unavailable)
}

func TestOAuthFirstPasswordConfigurationAndHandleRedactCustody(t *testing.T) {
	for _, value := range []any{OAuthFirstPasswordConfiguration{Environment: "private-environment"}, &OAuthFirstPasswordService{}} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
			text := fmt.Sprintf(verb, value)
			if !strings.Contains(text, "redacted") || strings.Contains(text, "private-environment") {
				t.Fatal("OAuth first-password diagnostics traversed retained custody")
			}
		}
		if wire, err := json.Marshal(value); err == nil || len(wire) != 0 {
			t.Fatal("OAuth first-password JSON exported runtime custody")
		}
		if wire, err := value.(interface{ MarshalText() ([]byte, error) }).MarshalText(); err == nil || len(wire) != 0 {
			t.Fatal("OAuth first-password text exported runtime custody")
		}
		var diagnostic bytes.Buffer
		slog.New(slog.NewJSONHandler(&diagnostic, nil)).Info("workflow", "owner", value)
		if !strings.Contains(diagnostic.String(), "redacted") || strings.Contains(diagnostic.String(), "private-environment") {
			t.Fatal("OAuth first-password structured diagnostics traversed retained custody")
		}
	}
}
