package risk

import (
	"bytes"
	"context"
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
