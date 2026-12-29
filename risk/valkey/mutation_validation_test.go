package valkey

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/risk"
)

// Each caller callback is refused on its own, the newest TLS floor is
// accepted, and the preference slices are bounded at their limits.
func TestSupportedNativeTLSRefusesEachCallbackAlone(t *testing.T) {
	base, _ := nativeTLSFixture(t)
	for name, tc := range map[string]struct {
		change func(*tls.Config)
		ok     bool
	}{
		"the fixture":     {func(*tls.Config) {}, true},
		"a TLS 1.3 floor": {func(c *tls.Config) { c.MinVersion = tls.VersionTLS13 }, true},
		"a peer certificate callback": {func(c *tls.Config) {
			c.VerifyPeerCertificate = func([][]byte, [][]*x509.Certificate) error { return nil }
		}, false},
		"a client certificate callback": {func(c *tls.Config) {
			c.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return nil, nil }
		}, false},
		"a server certificate callback": {func(c *tls.Config) {
			c.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return nil, nil }
		}, false},
		"a per-client config callback": {func(c *tls.Config) {
			c.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) { return nil, nil }
		}, false},
		"a key log writer":    {func(c *tls.Config) { c.KeyLogWriter = io.Discard }, false},
		"a clock":             {func(c *tls.Config) { c.Time = time.Now }, false},
		"16 cipher suites":    {func(c *tls.Config) { c.CipherSuites = make([]uint16, 16) }, true},
		"17 cipher suites":    {func(c *tls.Config) { c.CipherSuites = make([]uint16, 17) }, false},
		"8 curve preferences": {func(c *tls.Config) { c.CurvePreferences = make([]tls.CurveID, 8) }, true},
		"9 curve preferences": {func(c *tls.Config) { c.CurvePreferences = make([]tls.CurveID, 9) }, false},
	} {
		c := base.Clone()
		tc.change(c)
		if supportedNativeTLS(c) != tc.ok {
			t.Fatal("a TLS bound moved", name)
		}
	}
}

// Hostnames are accepted at one byte and at 253, with one-byte labels and
// every lowercase letter and digit, and refused one byte past each bound.
func TestNativeHostnameBounds(t *testing.T) {
	label := strings.Repeat("a", 63)
	host253 := label + "." + label + "." + label + "." + strings.Repeat("a", 61)
	for name, tc := range map[string]struct {
		host string
		ok   bool
	}{
		"a one-byte host":    {"a", true},
		"one-byte labels":    {"a.b", true},
		"a 253-byte host":    {host253, true},
		"a 254-byte host":    {host253 + "a", false},
		"a 64-byte label":    {label + "a.test", false},
		"every allowed byte": {"abcdefghijklmnopqrstuvwxyz-0123456789.test", true},
		"a byte past z":      {"valkey{.test", false},
	} {
		if nativeHostname(tc.host) != tc.ok {
			t.Fatal("a hostname bound moved", name)
		}
	}
}

// Wire integers are canonical decimals: a lone zero is accepted and a
// leading zero refused.
func TestParseWireIntegerLeadingZero(t *testing.T) {
	for value, ok := range map[string]bool{"0": true, "7": true, "01": false, "00": false, "9007199254740991": true} {
		if _, got := parseWireInteger(value); got != ok {
			t.Fatal("a wire integer bound moved", value)
		}
	}
}

// Recovery snapshot times are positive whole microseconds no later than
// the exact-integer maximum, and the observation leaves an hour of room
// below it.
func TestRecoveryArgumentsTimeBounds(t *testing.T) {
	plan := scriptPlan(t, "recovery-time-bounds", 9)
	plan.window = time.Hour
	marker := recoveryMarker(plan, "1", strings.Repeat("a", 32), int64(maximumExactInteger))
	hour := time.Hour.Microseconds()
	limit := int64(maximumExactInteger)
	call := func(observed, started time.Time) error {
		snapshots := make([]risk.Counter, len(plan.targets))
		for i, target := range plan.targets {
			snapshots[i] = risk.Counter{Kind: string(target.Dimension), Value: 1, ObservedAt: observed, WindowStartedAt: started, WindowExpiresAt: started.Add(plan.window)}
		}
		_, err := recoveryArguments(plan, marker, snapshots)
		return err
	}
	ordinary := time.UnixMicro(1_800_000_000_000_000)
	for name, tc := range map[string]struct {
		observed, started time.Time
		ok                bool
	}{
		"an ordinary window":                {ordinary, ordinary, true},
		"the latest window":                 {time.UnixMicro(limit - hour), time.UnixMicro(limit - hour), true},
		"an observation a microsecond late": {time.UnixMicro(limit - hour + 1), time.UnixMicro(limit - hour), false},
		"the epoch":                         {time.UnixMicro(0), time.UnixMicro(0), false},
		"a window started before the epoch": {time.UnixMicro(1), time.UnixMicro(-1_000_000), false},
		"a sub-microsecond window start":    {ordinary, ordinary.Add(-500 * time.Nanosecond), false},
	} {
		if err := call(tc.observed, tc.started); tc.ok != (err == nil) {
			t.Fatal("a recovery time bound moved", name, err)
		}
	}
}
