package risk

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"
)

func dimensionsOf(c CounterCommand) []Dimension {
	var dims []Dimension
	for _, target := range c.Bindings().Targets {
		dims = append(dims, target.Dimension)
	}
	return dims
}

// The dimensions a policy admits for a storage owner are exactly those its
// own coordinator prepares: the full profile, or the discovery set.
func TestAdmitsCounterDimensionsMatchesPreparedCommands(t *testing.T) {
	discovery := testPolicyConfig()
	discovery.PasskeyDiscovery, discovery.OAuthProviderDiscovery = true, true
	plain, err := NewPolicy(discovery)
	if err != nil {
		t.Fatal(err)
	}
	off, err := NewPolicy(testPolicyConfig())
	if err != nil {
		t.Fatal(err)
	}
	sso, err := NewSSODiscoveryPolicy(testPolicyConfig())
	if err != nil {
		t.Fatal(err)
	}
	key, err := NewCounterDigestKey(1, bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	prepare := func(t *testing.T, p Policy, op Action, subject Subject) CounterCommand {
		t.Helper()
		c, err := NewCounterCoordinator(CounterCoordinatorConfig{Policy: p, Keys: []CounterDigestKey{key}, Clock: func() time.Time { return time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC) }, Timeout: time.Second,
			Store: counterStoreFunc(func(context.Context, CounterCommand) (CounterResult, error) {
				return CounterResult{}, ErrInvalidCounterCommand
			})})
		if err != nil {
			t.Fatal(err)
		}
		command, err := c.Prepare(Context{Tenant: "tenant", Operation: op, Attempt: "attempt"}, subject, BeforeCredential)
		if err != nil {
			t.Fatal("fixture command refused", op, err)
		}
		return command
	}
	anonymous := Subject{Network: "192.0.2.1", Device: "device"}
	identified := Subject{Network: "192.0.2.1", Device: "device", IdentifierDigest: "0000000000000000000000000000000000000000000000000000000000000000"}
	for name, tc := range map[string]struct {
		policy  Policy
		op      Action
		subject Subject
		count   int
	}{
		"passkey without identifier": {plain, "identity.passkey.signin-options", anonymous, 3},
		"passkey with identifier":    {plain, "identity.passkey.signin-options", identified, 4},
		"oauth without identifier":   {plain, "identity.oauth.callback", anonymous, 3},
		"oauth with identifier":      {plain, "identity.oauth.callback", identified, 4},
		"password sign-in":           {plain, "identity.password.signin", identified, 4},
		"sso discovery":              {sso, ssoDiscoveryAction, anonymous, 3},
	} {
		command := prepare(t, tc.policy, tc.op, tc.subject)
		dims := dimensionsOf(command)
		if len(dims) != tc.count || !tc.policy.AdmitsCounterDimensions(tc.op, BeforeCredential, dims) {
			t.Fatal("a prepared command's dimensions were not admitted", name, dims)
		}
	}
	full := []Dimension{TenantDimension, NetworkDimension, DeviceDimension, IdentifierDimension}
	for name, tc := range map[string]struct {
		policy Policy
		op     Action
		phase  Phase
		dims   []Dimension
	}{
		"discovery set off a discovery operation": {plain, "identity.password.signin", BeforeCredential, discoveryDimensions},
		"full set for SSO discovery":              {sso, ssoDiscoveryAction, BeforeCredential, full},
		"reordered":                               {plain, "identity.password.signin", BeforeCredential, []Dimension{NetworkDimension, TenantDimension, DeviceDimension, IdentifierDimension}},
		"wrong phase":                             {plain, "identity.password.signin", BeforeReturn, full},
		"disabled SSO discovery":                  {plain, ssoDiscoveryAction, BeforeCredential, discoveryDimensions},
		"unknown operation":                       {plain, "identity.unknown", BeforeCredential, full},
		"zero policy":                             {Policy{}, "identity.password.signin", BeforeCredential, full},
		"superset":                                {plain, "identity.password.signin", BeforeCredential, append(slices.Clone(full), SubjectDimension)},
		"passkey discovery off":                   {off, "identity.passkey.signin-options", BeforeCredential, discoveryDimensions},
		"oauth discovery off":                     {off, "identity.oauth.callback", BeforeCredential, discoveryDimensions},
		"reserve with command":                    {plain, "identity.password.change", ReserveWithCommand, []Dimension{TenantDimension, SubjectDimension, SessionDimension, NetworkDimension}},
	} {
		if tc.policy.AdmitsCounterDimensions(tc.op, tc.phase, tc.dims) {
			t.Fatal("dimensions the policy never prepares were admitted", name)
		}
	}
}

// History of a discovery attempt may outlive the policy flag that prepared
// it, so history also admits exactly the discovery set for an operation the
// catalog marks discovery-capable. Everything else is judged as for a live
// command.
func TestAdmitsHistoryDimensionsKeepsDiscoveryHistoryAfterTheFlagTurnsOff(t *testing.T) {
	off, err := NewPolicy(testPolicyConfig())
	if err != nil {
		t.Fatal(err)
	}
	full := []Dimension{TenantDimension, NetworkDimension, DeviceDimension, IdentifierDimension}
	for _, op := range []Action{"identity.passkey.signin-options", "identity.passkey.signin-verify", "identity.oauth.signin-start", "identity.oauth.callback"} {
		if off.AdmitsCounterDimensions(op, BeforeCredential, discoveryDimensions) {
			t.Fatal("a live command with the discovery set was admitted with discovery off", op)
		}
		if !off.AdmitsHistoryDimensions(op, BeforeCredential, discoveryDimensions) {
			t.Fatal("discovery history was refused after discovery turned off", op)
		}
		if !off.AdmitsHistoryDimensions(op, BeforeCredential, full) {
			t.Fatal("identified history of a discovery-capable operation was refused", op)
		}
	}
	for name, tc := range map[string]struct {
		policy Policy
		op     Action
		phase  Phase
		dims   []Dimension
	}{
		"discovery set off a discovery operation": {off, "identity.password.signin", BeforeCredential, discoveryDimensions},
		"reordered discovery set":                 {off, "identity.passkey.signin-options", BeforeCredential, []Dimension{TenantDimension, DeviceDimension, NetworkDimension}},
		"discovery superset":                      {off, "identity.passkey.signin-options", BeforeCredential, []Dimension{TenantDimension, NetworkDimension, DeviceDimension, SubjectDimension}},
		"wrong phase":                             {off, "identity.passkey.signin-options", BeforeReturn, discoveryDimensions},
		"full SSO discovery set":                  {off, ssoDiscoveryAction, BeforeCredential, []Dimension{TenantDimension, NetworkDimension, DeviceDimension, IdentifierDimension}},
		"SSO discovery at the wrong phase":        {off, ssoDiscoveryAction, BeforeReturn, discoveryDimensions},
		"reserve with command":                    {off, "identity.password.change", ReserveWithCommand, []Dimension{TenantDimension, SubjectDimension, SessionDimension, NetworkDimension}},
		"zero policy":                             {Policy{}, "identity.passkey.signin-options", BeforeCredential, discoveryDimensions},
	} {
		if tc.policy.AdmitsHistoryDimensions(tc.op, tc.phase, tc.dims) {
			t.Fatal("history dimensions no policy ever prepared were admitted", name)
		}
	}
}

// OAuth proxy forwarding narrows its counters to tenant, network and
// resource when selected; history recorded then stays restorable after a
// policy without it.
func TestAdmitsHistoryDimensionsKeepsProxyForwardHistory(t *testing.T) {
	off, err := NewPolicy(testPolicyConfig())
	if err != nil {
		t.Fatal(err)
	}
	on, err := off.WithOAuthProxyForward()
	if err != nil {
		t.Fatal(err)
	}
	if !on.AdmitsCounterDimensions(oauthProxyForwardAction, BeforeCredential, proxyForwardDimensions) {
		t.Fatal("a selected proxy-forward policy refused its own dimensions")
	}
	if off.AdmitsCounterDimensions(oauthProxyForwardAction, BeforeCredential, proxyForwardDimensions) {
		t.Fatal("a live proxy-forward command was admitted without proxy forwarding")
	}
	if !off.AdmitsHistoryDimensions(oauthProxyForwardAction, BeforeCredential, proxyForwardDimensions) {
		t.Fatal("proxy-forward history was refused after proxy forwarding turned off")
	}
	full := []Dimension{TenantDimension, NetworkDimension, DeviceDimension, IdentifierDimension}
	if on.AdmitsCounterDimensions(oauthProxyForwardAction, BeforeCredential, full) {
		t.Fatal("a live four-dimension proxy-forward command was admitted with proxy forwarding selected")
	}
	if !on.AdmitsHistoryDimensions(oauthProxyForwardAction, BeforeCredential, full) {
		t.Fatal("proxy-forward history from before proxy forwarding was selected was refused")
	}
	for name, tc := range map[string]struct {
		op   Action
		dims []Dimension
	}{
		"proxy set off proxy forwarding": {"identity.password.signin", proxyForwardDimensions},
		"reordered proxy set":            {oauthProxyForwardAction, []Dimension{NetworkDimension, TenantDimension, ResourceDimension}},
		"discovery set for proxy":        {oauthProxyForwardAction, discoveryDimensions},
	} {
		if off.AdmitsHistoryDimensions(tc.op, BeforeCredential, tc.dims) {
			t.Fatal("history dimensions no policy prepared were admitted", name)
		}
	}
}

// Every narrowing flag, in both directions: history admits each list the
// policy could have prepared under either setting of that flag, so turning a
// flag on or off never strands earlier history, and nothing else.
func TestAdmitsHistoryDimensionsAcrossEveryFlagInBothDirections(t *testing.T) {
	full := []Dimension{TenantDimension, NetworkDimension, DeviceDimension, IdentifierDimension}
	base := testPolicyConfig()
	off, err := NewPolicy(base)
	if err != nil {
		t.Fatal(err)
	}
	discovery := base
	discovery.PasskeyDiscovery, discovery.OAuthProviderDiscovery = true, true
	discoveryOn, err := NewPolicy(discovery)
	if err != nil {
		t.Fatal(err)
	}
	proxyOn, err := off.WithOAuthProxyForward()
	if err != nil {
		t.Fatal(err)
	}
	ssoOn, err := NewSSODiscoveryPolicy(base)
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		policies []Policy
		op       Action
		admitted [][]Dimension
	}{
		"passkey discovery":   {[]Policy{off, discoveryOn}, "identity.passkey.signin-options", [][]Dimension{full, discoveryDimensions}},
		"oauth discovery":     {[]Policy{off, discoveryOn}, "identity.oauth.callback", [][]Dimension{full, discoveryDimensions}},
		"oauth proxy forward": {[]Policy{off, proxyOn}, oauthProxyForwardAction, [][]Dimension{full, proxyForwardDimensions}},
		"sso discovery":       {[]Policy{off, ssoOn}, ssoDiscoveryAction, [][]Dimension{discoveryDimensions}},
		"password sign-in":    {[]Policy{off, discoveryOn, proxyOn, ssoOn}, "identity.password.signin", [][]Dimension{full}},
	} {
		for i, policy := range tc.policies {
			for _, dims := range tc.admitted {
				if !policy.AdmitsHistoryDimensions(tc.op, BeforeCredential, dims) {
					t.Fatal("history a flag setting prepared was refused", name, i, dims)
				}
			}
			for _, near := range [][]Dimension{
				{NetworkDimension, TenantDimension, DeviceDimension},
				append(slices.Clone(full), SubjectDimension),
				{TenantDimension, NetworkDimension},
			} {
				if policy.AdmitsHistoryDimensions(tc.op, BeforeCredential, near) {
					t.Fatal("a near-miss history list was admitted", name, i, near)
				}
			}
		}
	}
	if ssoOn.AdmitsHistoryDimensions(ssoDiscoveryAction, BeforeCredential, full) {
		t.Fatal("full SSO discovery history, which no setting prepares, was admitted")
	}
	if off.AdmitsHistoryDimensions(ssoDiscoveryAction, BeforeCredential, full) {
		t.Fatal("full SSO discovery history was admitted by a policy that denies SSO discovery")
	}
	if off.AdmitsHistoryDimensions("identity.password.signin", BeforeCredential, proxyForwardDimensions) || off.AdmitsHistoryDimensions("identity.password.signin", BeforeCredential, discoveryDimensions) {
		t.Fatal("a narrowed set was admitted for an operation no flag narrows")
	}
}

// SSO discovery history is restored after SSO discovery is turned off: it
// only reinstates stricter counters, and refusing it would stall the whole
// tenant's recovery. Live SSO discovery stays denied.
func TestAdmitHistoryKeepsSSODiscoveryAfterItIsTurnedOff(t *testing.T) {
	off, err := NewPolicy(testPolicyConfig())
	if err != nil {
		t.Fatal(err)
	}
	on, err := NewSSODiscoveryPolicy(testPolicyConfig())
	if err != nil {
		t.Fatal(err)
	}
	live, err := off.Admit(ssoDiscoveryAction)
	if err != nil || live.Preflight != Deny {
		t.Fatal("live SSO discovery was admitted with SSO discovery off", err)
	}
	history, err := off.AdmitHistory(ssoDiscoveryAction)
	enabled, _ := on.Admit(ssoDiscoveryAction)
	if err != nil || history.Preflight != "" || !reflect.DeepEqual(history, enabled) {
		t.Fatal("SSO discovery history was not admitted as the enabled policy admits it", err)
	}
	if again, _ := off.Admit(ssoDiscoveryAction); again.Preflight != Deny {
		t.Fatal("admitting history enabled live SSO discovery")
	}
	for _, op := range []Action{"identity.password.signin", "identity.passkey.signin-options", "identity.unknown"} {
		want, wantErr := off.Admit(op)
		got, gotErr := off.AdmitHistory(op)
		if !reflect.DeepEqual(got, want) || !errors.Is(gotErr, wantErr) && gotErr != wantErr {
			t.Fatal("history admission differs from Admit outside SSO discovery", op)
		}
	}
	if _, err := (Policy{}).AdmitHistory(ssoDiscoveryAction); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatal("a zero policy admitted history", err)
	}
}
