package postgres

import (
	"bytes"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/risk"
)

// The record cipher's key ring is bounded at 16 keys of 32 nonzero bytes
// under references of at most 128 bytes drawn from [A-Za-z0-9_-].
func TestNewRecordCipherBounds(t *testing.T) {
	key := func(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }
	ring := func(n int) map[string][]byte {
		keys := make(map[string][]byte, n)
		for i := range n {
			keys["k"+strconv.Itoa(i)] = key(byte(i + 1))
		}
		return keys
	}
	long := strings.Repeat("r", 128)
	for name, tc := range map[string]struct {
		keys    map[string][]byte
		current string
		ok      bool
	}{
		"one key":                      {ring(1), "k0", true},
		"sixteen keys":                 {ring(16), "k0", true},
		"seventeen keys":               {ring(17), "k0", false},
		"no keys":                      {map[string][]byte{}, "k0", false},
		"no current reference":         {ring(1), "", false},
		"a current key missing":        {ring(1), "k9", false},
		"a 128-byte reference":         {map[string][]byte{long: key(1)}, long, true},
		"a 129-byte reference":         {map[string][]byte{long + "r": key(1)}, long + "r", false},
		"a 129-byte other reference":   {map[string][]byte{"k0": key(1), long + "r": key(2)}, "k0", false},
		"a 31-byte key":                {map[string][]byte{"k0": key(1)[:31]}, "k0", false},
		"an all-zero key":              {map[string][]byte{"k0": make([]byte, 32)}, "k0", false},
		"a key ending in a zero byte":  {map[string][]byte{"k0": append(key(1)[:31], 0)}, "k0", true},
		"every allowed reference byte": {map[string][]byte{"azAZ09-_": key(1)}, "azAZ09-_", true},
	} {
		if _, err := newRecordCipher(tc.keys, tc.current); tc.ok != (err == nil) {
			t.Fatal("a record cipher bound moved", name, err)
		}
	}
	for _, b := range []byte{'`', '{', '@', '[', '/', ':', '.'} {
		reference := "k" + string(b)
		if _, err := newRecordCipher(map[string][]byte{reference: key(1)}, reference); err == nil {
			t.Fatal("a reference byte outside [A-Za-z0-9_-] was accepted", string(b))
		}
	}
}

// Schemas are 1 to 63 lowercase letters, digits after the first byte and
// underscores, and never a system or shared schema.
func TestValidSchemaBounds(t *testing.T) {
	for schema, ok := range map[string]bool{
		"a": true, strings.Repeat("a", 63): true, strings.Repeat("a", 64): false, "": false,
		"public": false, "identity": false, "information_schema": false, "pg_risk": false, "pgrisk": true,
		"a1": true, "z9": true, "a0": true, "1a": false, "_": true, "a-b": false, "aZ": false, "a`": false, "a{": false, "a/": false, "a:": false,
	} {
		if validSchema(schema) != ok {
			t.Fatal("a schema bound moved", strconv.Quote(schema))
		}
	}
}

// Record times are nonzero UTC instants in years 1 to 9999 at whole
// microseconds.
func TestRecordTimeBounds(t *testing.T) {
	for name, tc := range map[string]struct {
		at time.Time
		ok bool
	}{
		"an ordinary time":    {time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC), true},
		"a whole microsecond": {time.Date(2026, 12, 30, 0, 0, 0, 1000, time.UTC), true},
		"year 1":              {time.Date(1, 1, 1, 0, 0, 0, 1000, time.UTC), true},
		"year 9999":           {time.Date(9999, 12, 31, 0, 0, 0, 0, time.UTC), true},
		"year 0":              {time.Date(0, 6, 1, 0, 0, 0, 0, time.UTC), false},
		"year 10000":          {time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC), false},
		"a nanosecond":        {time.Date(2026, 12, 30, 0, 0, 0, 1, time.UTC), false},
		"another location":    {time.Date(2026, 12, 30, 0, 0, 0, 0, time.FixedZone("x", 3600)), false},
		"the zero time":       {time.Time{}, false},
	} {
		if recordTime(tc.at) != tc.ok {
			t.Fatal("a record time bound moved", name)
		}
	}
}

// The captcha site authority refuses each invalid field on its own, and
// accepts every provider and the duration bounds at their limits.
func TestNewCaptchaSiteAuthorityFields(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(*CaptchaSiteAuthorityConfig)
		ok     bool
	}{
		"the fixture":                    {func(*CaptchaSiteAuthorityConfig) {}, true},
		"a one-millisecond bound":        {func(c *CaptchaSiteAuthorityConfig) { c.MaximumDuration = time.Millisecond }, true},
		"a sub-millisecond bound":        {func(c *CaptchaSiteAuthorityConfig) { c.MaximumDuration = time.Millisecond - 1 }, false},
		"a thirty-second bound":          {func(c *CaptchaSiteAuthorityConfig) { c.MaximumDuration = 30 * time.Second }, true},
		"a bound past thirty seconds":    {func(c *CaptchaSiteAuthorityConfig) { c.MaximumDuration = 30*time.Second + 1 }, false},
		"an invalid schema":              {func(c *CaptchaSiteAuthorityConfig) { c.Schema = "public" }, false},
		"an invalid policy":              {func(c *CaptchaSiteAuthorityConfig) { c.PolicyID = "" }, false},
		"policy version zero":            {func(c *CaptchaSiteAuthorityConfig) { c.PolicyVersion = 0 }, false},
		"an invalid authority":           {func(c *CaptchaSiteAuthorityConfig) { c.AuthorityNamespace = "" }, false},
		"recaptcha":                      {func(c *CaptchaSiteAuthorityConfig) { c.Provider = "recaptcha" }, true},
		"hcaptcha":                       {func(c *CaptchaSiteAuthorityConfig) { c.Provider = "hcaptcha" }, true},
		"captchafox":                     {func(c *CaptchaSiteAuthorityConfig) { c.Provider = "captchafox" }, true},
		"another provider":               {func(c *CaptchaSiteAuthorityConfig) { c.Provider = "other" }, false},
		"an empty site":                  {func(c *CaptchaSiteAuthorityConfig) { c.Site = "" }, false},
		"an empty API profile":           {func(c *CaptchaSiteAuthorityConfig) { c.APIProfile = "" }, false},
		"an empty configuration version": {func(c *CaptchaSiteAuthorityConfig) { c.ConfigurationVersion = "" }, false},
	} {
		c := siteAuthorityConfig()
		tc.change(&c)
		if _, err := NewCaptchaSiteAuthority(c); tc.ok != (err == nil) {
			t.Fatal("a captcha site authority field moved", name, err)
		}
	}
}

// The risk policy change authority accepts each length and duration bound
// at its limit, needs the next policy to be the current one tightened, and
// refuses a zero or repeated evidence key.
func TestNewRiskPolicyChangeAuthorityFields(t *testing.T) {
	evidence := make([]risk.EvidenceKey, 16)
	for i := range evidence {
		key, err := risk.NewEvidenceKey(uint32(i+1), bytes.Repeat([]byte{byte(2*i + 1)}, 32), bytes.Repeat([]byte{byte(2*i + 2)}, 32))
		if err != nil {
			t.Fatal(err)
		}
		evidence[i] = key
	}
	// The same profiles as protectedConfig's policy under another version.
	pc := risk.PolicyConfig{Version: 4, Limits: risk.VelocityLimits{MaxDimensions: 4, MaxCounters: 16, MaxWindow: time.Hour, MaxLimit: 120, KeyBytes: 64, RetryAfterMax: time.Hour}, Profiles: []risk.Profile{
		{Class: risk.Authentication, Phase: risk.BeforeCredential, Dimensions: []risk.Dimension{risk.TenantDimension, risk.NetworkDimension, risk.DeviceDimension, risk.IdentifierDimension}, Window: 5 * time.Minute, Limit: 10, ThresholdAction: risk.Throttle, EvidenceTTL: 5 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4},
		{Class: risk.CredentialMutation, Phase: risk.ReserveWithCommand, Dimensions: []risk.Dimension{risk.TenantDimension, risk.SubjectDimension, risk.SessionDimension, risk.NetworkDimension}, Window: 15 * time.Minute, Limit: 5, ThresholdAction: risk.Deny, EvidenceTTL: 15 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4},
		{Class: risk.Privileged, Phase: risk.ReserveWithCommand, Dimensions: []risk.Dimension{risk.TenantDimension, risk.ActorDimension, risk.ResourceDimension, risk.NetworkDimension}, Window: time.Hour, Limit: 20, ThresholdAction: risk.Deny, EvidenceTTL: 15 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4},
		{Class: risk.StateNeutralRead, Phase: risk.BeforeReturn, Dimensions: []risk.Dimension{risk.TenantDimension, risk.SubjectOrNetworkDimension}, Window: time.Minute, Limit: 120, ThresholdAction: risk.Throttle, EvidenceTTL: time.Minute, Unknown: risk.StepUpWithIndependentFactor, MaxCounters: 2},
	}}
	for i := range pc.Profiles {
		pc.Profiles[i].RequiredSignals = []string{"status", "velocity"}
	}
	unrelated, err := risk.NewPolicy(pc)
	if err != nil {
		t.Fatal(err)
	}
	foreignNext, err := unrelated.TightenAuthenticationLimit(9)
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		change func(*RiskPolicyChangeConfig)
		ok     bool
	}{
		"the fixture":                      {func(*RiskPolicyChangeConfig) {}, true},
		"a 128-byte policy":                {func(c *RiskPolicyChangeConfig) { c.PolicyID = strings.Repeat("p", 128) }, true},
		"a 128-byte authority":             {func(c *RiskPolicyChangeConfig) { c.AuthorityNamespace = strings.Repeat("a", 128) }, true},
		"a 64-byte digest key reference":   {func(c *RiskPolicyChangeConfig) { c.DigestKeyReference = strings.Repeat("d", 64) }, true},
		"a 65-byte digest key reference":   {func(c *RiskPolicyChangeConfig) { c.DigestKeyReference = strings.Repeat("d", 65) }, false},
		"a one-millisecond bound":          {func(c *RiskPolicyChangeConfig) { c.MaximumDuration = time.Millisecond }, true},
		"a thirty-second bound":            {func(c *RiskPolicyChangeConfig) { c.MaximumDuration = 30 * time.Second }, true},
		"sixteen evidence keys":            {func(c *RiskPolicyChangeConfig) { c.EvidenceKeys = evidence }, true},
		"a zero evidence key":              {func(c *RiskPolicyChangeConfig) { c.EvidenceKeys = []risk.EvidenceKey{{}} }, false},
		"a repeated evidence key":          {func(c *RiskPolicyChangeConfig) { c.EvidenceKeys = []risk.EvidenceKey{evidence[0], evidence[0]} }, false},
		"a next policy of another lineage": {func(c *RiskPolicyChangeConfig) { c.Next = foreignNext }, false},
	} {
		c := policyChangeConfig(t)
		tc.change(&c)
		if _, err := NewRiskPolicyChangeAuthority(c); tc.ok != (err == nil) {
			t.Fatal("a risk policy change authority field moved", name, err)
		}
	}
}
