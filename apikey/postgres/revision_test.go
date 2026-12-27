package postgres

import (
	"bytes"
	"errors"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/apikey"
)

type revisionClock struct{ at time.Time }

func (c revisionClock) Now() time.Time { return c.at }

func revisionService(t *testing.T, state apikey.ConfigurationState) (*Service, apikey.Configuration, time.Time) {
	t.Helper()
	old, err := apikey.NewConfiguration(apikey.ConfigurationSpec{ID: "revision-test", Revision: 1, State: apikey.ConfigurationActive, Issuer: "https://issuer.example", Environment: "test", Audience: "resource-api", PermissionReduction: apikey.PermissionReductionNarrow, MaximumLifetime: 90 * 24 * time.Hour, MaximumRead: time.Second, Quota: apikey.QuotaUnlimited, Cache: apikey.CacheDisabled})
	if err != nil {
		t.Fatal(err)
	}
	currentSpec := old.Spec()
	currentSpec.Revision++
	current, err := apikey.NewConfiguration(currentSpec)
	if err != nil {
		t.Fatal(err)
	}
	retainedSpec := old.Spec()
	retainedSpec.State = state
	retained, err := apikey.NewConfiguration(retainedSpec)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	until := now.Add(time.Hour)
	c := ServiceConfig{Configuration: current, Clock: revisionClock{now}, RetainedRevision: &RetainedRevisionConfig{Configuration: retained, VerifyUntil: until}}
	return &Service{issuanceConfiguration: current, config: func() ServiceConfig { return c }}, old, until
}

func TestRetainedRevisionPreservesActualOriginalCommandAndEnvelopeContext(t *testing.T) {
	for _, state := range []apikey.ConfigurationState{apikey.ConfigurationVerifyOnly, apikey.ConfigurationDeprecated} {
		p, active, _ := organizationVerificationFixture(t)
		currentSpec := active.Spec()
		currentSpec.Revision++
		current, _ := apikey.NewConfiguration(currentSpec)
		retainedSpec := active.Spec()
		retainedSpec.State = state
		retained, _ := apikey.NewConfiguration(retainedSpec)
		configuration := p.service.config()
		configuration.Configuration = current
		configuration.RetainedRevision = &RetainedRevisionConfig{Configuration: retained, VerifyUntil: time.Now().UTC().Add(time.Hour).Truncate(time.Microsecond)}
		configuration.Clock = revisionClock{time.Now().UTC()}
		selected := &Service{issuanceConfiguration: current, config: func() ServiceConfig { return configuration }}
		effective, err := selected.selectedConfiguration(active.Spec().ID, active.Spec().Revision)
		if err != nil {
			t.Fatal(err)
		}
		original, err := p.originalCommand()
		if err != nil {
			t.Fatal(err)
		}
		p.original = original
		originalContext, err := p.snapshotContext(1)
		if err != nil {
			t.Fatal(err)
		}
		p.service = selected.withConfiguration(effective)
		replayed, err := p.originalCommand()
		if err != nil || !reflect.DeepEqual(original, replayed) {
			t.Fatal("retirement changed actual original command intent", err)
		}
		p.original = replayed
		replayedContext, err := p.snapshotContext(1)
		if err != nil || !reflect.DeepEqual(originalContext, replayedContext) {
			t.Fatal("retirement changed original preparation AAD", err)
		}
	}
}

func TestRetainedRevisionHistoricalRecordCannotBecomeAuthentication(t *testing.T) {
	s, old, until := revisionService(t, apikey.ConfigurationDeprecated)
	_, record := recordFixture(t)
	record.ConfigurationID = old.Spec().ID
	wire, err := encodeRecord(record, old)
	if err != nil {
		t.Fatal(err)
	}
	configuration := s.config()
	configuration.Clock = revisionClock{until}
	s.config = func() ServiceConfig { return configuration }
	decoded, err := s.recordConfiguration(old.Spec().ID, wire)
	if err != nil || decoded.Spec().Revision != old.Spec().Revision || decoded.AllowsVerification() || decoded.AllowsIssuance() {
		t.Fatal("expired historical decoding changed authentication eligibility", err)
	}
	if _, err := decodeRecord(wire, decoded); err != nil {
		t.Fatal("original metadata cannot be decoded after cutoff", err)
	}
	for _, bad := range [][]byte{
		bytes.Replace(wire, []byte(`"ConfigurationRevision":1`), []byte(`"ConfigurationRevision":3`), 1),
		bytes.Replace(wire, []byte(old.Spec().ID), []byte("foreign"), 1),
		append(bytes.Clone(wire), []byte(" {}")...),
	} {
		if _, err := s.recordConfiguration(old.Spec().ID, bad); err == nil {
			t.Fatal("missing/foreign/noncanonical stored revision selected")
		}
	}
}

func TestRetainedRevisionAuthorityBindsExactDeploymentAndAdoptionEpoch(t *testing.T) {
	s, _, until := revisionService(t, apikey.ConfigurationVerifyOnly)
	current, _ := configurationDigest(s.issuanceConfiguration)
	retained, _ := configurationDigest(s.config().RetainedRevision.Configuration)
	row := retainedRevisionAuthority{currentRevision: strconv.FormatUint(s.issuanceConfiguration.Spec().Revision, 10), retainedRevision: "1", epoch: "7", currentDigest: current[:], retainedDigest: retained[:], until: until, enabled: true}
	if err := row.validate(s, 9); err != nil {
		t.Fatal("later key/config epoch discarded exact immutable migration", err)
	}
	for _, change := range []func(*retainedRevisionAuthority){
		func(r *retainedRevisionAuthority) { r.enabled = false },
		func(r *retainedRevisionAuthority) { r.currentRevision = "3" },
		func(r *retainedRevisionAuthority) { r.retainedRevision = "2" },
		func(r *retainedRevisionAuthority) { r.epoch = "10" },
		func(r *retainedRevisionAuthority) { r.epoch = "0" },
		func(r *retainedRevisionAuthority) { r.currentDigest = []byte("foreign") },
		func(r *retainedRevisionAuthority) { r.retainedDigest = []byte("foreign") },
		func(r *retainedRevisionAuthority) { r.until = until.Add(time.Microsecond) },
	} {
		bad := row
		change(&bad)
		if !errors.Is(bad.validate(s, 9), apikey.ErrDenied) {
			t.Fatal("stale, disabled, or mismatched retained authority admitted")
		}
	}
}

func TestRetainedRevisionSelectionPreservesOriginalActiveIntentFrame(t *testing.T) {
	for _, tc := range []struct {
		name  string
		state apikey.ConfigurationState
	}{{"verify-only", apikey.ConfigurationVerifyOnly}, {"deprecated", apikey.ConfigurationDeprecated}} {
		state := tc.state
		t.Run(tc.name, func(t *testing.T) {
			s, original, until := revisionService(t, state)
			selected, err := s.selectedConfiguration(original.Spec().ID, original.Spec().Revision)
			if err != nil || selected.Spec().State != state || selected.AllowsIssuance() || !selected.AllowsVerificationAt(s.config().Clock.Now()) || !selected.VerificationDeadline().Equal(until) {
				t.Fatal("explicit compatible stored old revision was not selected", err)
			}
			if got := s.withConfiguration(selected).verificationConfigurationSpec(); got != original.Spec() {
				t.Fatal("retirement changed original verification intent/AAD profile bytes")
			}
			current, err := s.selectedConfiguration(s.issuanceConfiguration.Spec().ID, s.issuanceConfiguration.Spec().Revision)
			if err != nil || current != s.issuanceConfiguration || !current.AllowsIssuance() {
				t.Fatal("retained selection replaced the sole current issuer", err)
			}
			for _, clock := range []time.Time{until, until.Add(time.Microsecond)} {
				c := s.config()
				c.Clock = revisionClock{clock}
				expired := *s
				expired.config = func() ServiceConfig { return c }
				if _, err := expired.selectedConfiguration(original.Spec().ID, original.Spec().Revision); !errors.Is(err, apikey.ErrDenied) {
					t.Fatal("expired retained revision selected for fresh verification", err)
				}
			}
		})
	}
}

func TestRetainedRevisionCompositionDelegatesCompatibilityToRootPolicy(t *testing.T) {
	s, _, until := revisionService(t, apikey.ConfigurationVerifyOnly)
	valid := s.config()
	if err := validateServiceConfigurations(valid); err != nil {
		t.Fatal("valid explicit root-compatible revision composition rejected", err)
	}
	for _, change := range []func(*RetainedRevisionConfig){
		func(r *RetainedRevisionConfig) { r.VerifyUntil = time.Time{} },
		func(r *RetainedRevisionConfig) { r.VerifyUntil = until.Add(time.Nanosecond) },
		func(r *RetainedRevisionConfig) {
			spec := r.Configuration.Spec()
			spec.State = apikey.ConfigurationActive
			r.Configuration, _ = apikey.NewConfiguration(spec)
		},
		func(r *RetainedRevisionConfig) {
			spec := r.Configuration.Spec()
			spec.State = apikey.ConfigurationDisabled
			r.Configuration, _ = apikey.NewConfiguration(spec)
		},
		func(r *RetainedRevisionConfig) {
			spec := r.Configuration.Spec()
			spec.ID += "-different"
			r.Configuration, _ = apikey.NewConfiguration(spec)
		},
		func(r *RetainedRevisionConfig) {
			spec := r.Configuration.Spec()
			spec.MaximumLifetime += time.Hour
			r.Configuration, _ = apikey.NewConfiguration(spec)
		},
	} {
		c, retained := valid, *valid.RetainedRevision
		change(&retained)
		c.RetainedRevision = &retained
		if err := validateServiceConfigurations(c); !errors.Is(err, apikey.ErrInvalid) {
			t.Fatal("native composition admitted incompatible/unbounded retained policy", err)
		}
	}
}

// Deletion and expiry page every row of a configuration ID, which after
// adoption holds both revisions. Each row must decode and re-encode under its
// own stored revision, also after the cutoff, or one retained key stops them.
func TestRetainedRevisionStoredRecordDecodesEachRevisionForTerminalWork(t *testing.T) {
	s, old, until := revisionService(t, apikey.ConfigurationVerifyOnly)
	configuration := s.config()
	configuration.Clock = revisionClock{until.Add(time.Hour)}
	s.config = func() ServiceConfig { return configuration }
	for _, profile := range []apikey.Configuration{old, s.issuanceConfiguration} {
		_, record := recordFixture(t)
		record.ConfigurationID, record.ConfigurationRevision = profile.Spec().ID, profile.Spec().Revision
		wire, err := encodeRecord(record, profile)
		if err != nil {
			t.Fatal(err)
		}
		decoded, selected, err := s.storedRecord(profile.Spec().ID, wire, true)
		if err != nil || decoded.ConfigurationRevision != profile.Spec().Revision || selected.Spec().Revision != profile.Spec().Revision {
			t.Fatal("stored row did not decode under its own revision", profile.Spec().Revision, err)
		}
		tombstone, changed, err := expiredTombstone(decoded, selected, decoded.Owner.Spec().TenantID, decoded.ExpiresAt, time.Time{})
		if err != nil || !changed {
			t.Fatal("terminal tombstone refused a stored revision", profile.Spec().Revision, err)
		}
		if _, err := encodeRecord(tombstone, selected); err != nil {
			t.Fatal("terminal tombstone could not be encoded under its own revision", err)
		}
		// The defect this replaces: the current profile cannot decode the row.
		if _, err := decodeRecord(wire, s.issuanceConfiguration); profile == old && err == nil {
			t.Fatal("current profile decoded a retained row")
		}
	}
	if _, _, err := s.storedRecord("foreign", []byte(`{}`), true); err == nil {
		t.Fatal("unparseable row decoded")
	}
	// Without an installed retained row only the current profile applies.
	_, record := recordFixture(t)
	record.ConfigurationID, record.ConfigurationRevision = old.Spec().ID, old.Spec().Revision
	wire, err := encodeRecord(record, old)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.storedRecord(old.Spec().ID, wire, false); err == nil {
		t.Fatal("retained row decoded without an installed retained revision")
	}
}

// A canonical record of the requested configuration stored at another
// revision is no candidate of the requested revision; anything else is not
// classified as such.
func TestStoredAtOtherRevisionIsNoCandidate(t *testing.T) {
	c, record := recordFixture(t)
	wire, err := encodeRecord(record, c)
	if err != nil {
		t.Fatal(err)
	}
	spec := c.Spec()
	request := apikey.AtomicVerificationRequest{TenantID: record.Owner.Spec().TenantID, ConfigurationID: spec.ID, ConfigurationRevision: spec.Revision + 1}
	if !storedAtOtherRevision(wire, request) {
		t.Fatal("a row at another revision was not recognized")
	}
	for name, change := range map[string]func(*apikey.AtomicVerificationRequest){
		"same-revision":       func(r *apikey.AtomicVerificationRequest) { r.ConfigurationRevision = spec.Revision },
		"other-configuration": func(r *apikey.AtomicVerificationRequest) { r.ConfigurationID = "other-keys" },
		"other-tenant":        func(r *apikey.AtomicVerificationRequest) { r.TenantID = "other-tenant" },
	} {
		r := request
		change(&r)
		if storedAtOtherRevision(wire, r) {
			t.Fatal("a row was misclassified as another revision", name)
		}
	}
	if storedAtOtherRevision([]byte(`{"not":"a record"}`), request) {
		t.Fatal("a malformed row was classified as another revision")
	}
}
