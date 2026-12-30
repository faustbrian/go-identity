package postgres

import (
	"bytes"
	"slices"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk"
)

// withField returns c's feature command with the field name changed, or
// dropped when change is nil. The field must exist.
func withField(t *testing.T, c identity.Command, name string, change func(*identity.FeatureValue)) identity.Command {
	t.Helper()
	s, ok := c.Feature()
	if !ok {
		t.Fatal("not a feature command")
	}
	i := slices.IndexFunc(s.Fields, func(f identity.FeatureField) bool { return f.Name == name })
	if i < 0 {
		t.Fatal("no field", name)
	}
	if change == nil {
		s.Fields = slices.Delete(s.Fields, i, i+1)
	} else {
		change(&s.Fields[i].Value)
	}
	out, err := identity.NewFeatureCommand(s)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// withExtraField returns c's feature command with one more text field.
func withExtraField(t *testing.T, c identity.Command, name, value string) identity.Command {
	t.Helper()
	s, ok := c.Feature()
	if !ok || slices.ContainsFunc(s.Fields, func(f identity.FeatureField) bool { return f.Name == name }) {
		t.Fatal("cannot add field", name)
	}
	s.Fields = append(s.Fields, identity.FeatureField{Name: name, Value: identity.FeatureValue{Kind: identity.FeatureText, Text: value}})
	out, err := identity.NewFeatureCommand(s)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// The captcha site disable command decodes only as the authority prepared
// it: each field with its exact kind and value, all seven present.
func TestCaptchaSiteDisableDecodeRefusesEachTamperedField(t *testing.T) {
	a, err := NewCaptchaSiteAuthority(siteAuthorityConfig())
	if err != nil {
		t.Fatal(err)
	}
	op := identity.CaptchaSiteDisableOperation()
	b := identity.CommandBinding{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: siteAuthorityConfig().TenantID, ActorID: "AwMDAwMDAwMDAwMDAwMDAw", ActorKind: authorization.SubjectServiceAccount, RecordID: string(siteAuthorityConfig().SiteID), OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: 1, PolicyID: "captcha-policy", PolicyVersion: 9, CorrelationID: "AQEBAQEBAQEBAQEBAQEBAQ"}
	prepared, err := a.PrepareDisable(b, 7)
	if err != nil {
		t.Fatal(err)
	}
	if _, event, epoch, err := a.decode(prepared); err != nil || event == "" || epoch != 7 {
		t.Fatal("the prepared command did not decode", err, epoch)
	}
	text := func(value string) func(*identity.FeatureValue) {
		return func(v *identity.FeatureValue) { *v = identity.FeatureValue{Kind: identity.FeatureText, Text: value} }
	}
	number := func(value uint64) func(*identity.FeatureValue) {
		return func(v *identity.FeatureValue) {
			*v = identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: value}
		}
	}
	foreign := b
	foreign.TenantID = "BgYGBgYGBgYGBgYGBgYGBg"
	foreignSpec, _ := prepared.Feature()
	foreignSpec.Binding = foreign
	foreignCommand, err := identity.NewFeatureCommand(foreignSpec)
	if err != nil {
		t.Fatal(err)
	}
	for name, command := range map[string]identity.Command{
		"another provider":         withField(t, prepared, "site.provider", text("recaptcha")),
		"another site":             withField(t, prepared, "site.site", text("other-site")),
		"another profile":          withField(t, prepared, "site.profile", text("siteverify/v1")),
		"another configuration":    withField(t, prepared, "site.configuration", text("fixture-v2")),
		"revision 2":               withField(t, prepared, "site.revision", number(2)),
		"a zero actor epoch":       withField(t, prepared, "site.actor-epoch", number(0)),
		"an unparsable event":      withField(t, prepared, "site.event-id", text("not-an-event")),
		"the command's own id":     withField(t, prepared, "site.event-id", text(string(b.CommandID))),
		"a missing field":          withField(t, prepared, "site.revision", nil),
		"another tenant's binding": foreignCommand,
	} {
		if _, _, _, err := a.decode(command); err == nil {
			t.Fatal("a tampered disable command decoded", name)
		}
	}
}

// assertExactDecode requires decode to accept prepared and to refuse each
// single tampering of a ten-field captcha site command: another tenant's
// binding, an extra or missing field, a renamed field, another value of a
// text, number or bytes field, a zero actor epoch, and an event that is a
// number, unparsable or the command's own ID.
func assertExactDecode(t *testing.T, prepared identity.Command, b identity.CommandBinding, decode func(identity.Command) error) {
	t.Helper()
	if err := decode(prepared); err != nil {
		t.Fatal("the prepared command did not decode", err)
	}
	text := func(value string) func(*identity.FeatureValue) {
		return func(v *identity.FeatureValue) { *v = identity.FeatureValue{Kind: identity.FeatureText, Text: value} }
	}
	number := func(value uint64) func(*identity.FeatureValue) {
		return func(v *identity.FeatureValue) {
			*v = identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: value}
		}
	}
	rebuilt := func(change func(*identity.FeatureCommandSpec)) identity.Command {
		s, _ := prepared.Feature()
		change(&s)
		c, err := identity.NewFeatureCommand(s)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	foreign := b
	foreign.TenantID = "BgYGBgYGBgYGBgYGBgYGBg"
	for name, command := range map[string]identity.Command{
		"another tenant's binding": rebuilt(func(s *identity.FeatureCommandSpec) { s.Binding = foreign }),
		"an extra trailing field":  withExtraField(t, prepared, "site.zzz", "extra"),
		"a renamed field": rebuilt(func(s *identity.FeatureCommandSpec) {
			for i := range s.Fields {
				if s.Fields[i].Name == "site.revision" {
					s.Fields[i].Name = "site.revisioo"
				}
			}
		}),
		"another provider":            withField(t, prepared, "site.provider", text("other-provider")),
		"another revision":            withField(t, prepared, "site.revision", number(99)),
		"another verifier commitment": withField(t, prepared, "site.verifier-before", func(v *identity.FeatureValue) { v.Bytes = bytes.Repeat([]byte{0xee}, 32) }),
		"a zero actor epoch":          withField(t, prepared, "site.actor-epoch", number(0)),
		"an event as a number":        withField(t, prepared, "site.event-id", number(1)),
		"an unparsable event":         withField(t, prepared, "site.event-id", text("not-an-event")),
		"the command's own id":        withField(t, prepared, "site.event-id", text(string(b.CommandID))),
		"a missing field":             withField(t, prepared, "site.revision", nil),
	} {
		if err := decode(command); err == nil {
			t.Fatal("a tampered command decoded", name)
		}
	}
}

// The captcha secret rotation command decodes only as the rotation prepared
// it, field for field.
func TestCaptchaSecretRotationDecodeRefusesEachTamperedField(t *testing.T) {
	site, key, _, currentConfig, nextConfig := secretNativeConfiguration(t)
	current, err := risk.NewCaptchaEvidenceCustody(currentConfig)
	if err != nil {
		t.Fatal(err)
	}
	next, err := risk.NewCaptchaEvidenceCustody(nextConfig)
	if err != nil {
		t.Fatal(err)
	}
	rotation, err := NewCaptchaSiteSecretRotation(CaptchaSiteSecretRotationConfig{Authority: site, Current: current, Next: next, EvidenceKeys: []risk.EvidenceKey{key}})
	if err != nil {
		t.Fatal(err)
	}
	op := identity.CaptchaSiteSecretRotateOperation()
	b := identity.CommandBinding{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: site.config.TenantID, ActorID: "AwMDAwMDAwMDAwMDAwMDAw", ActorKind: authorization.SubjectServiceAccount, RecordID: string(site.config.SiteID), OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: 1, PolicyID: site.config.PolicyID, PolicyVersion: site.config.PolicyVersion, CorrelationID: "AQEBAQEBAQEBAQEBAQEBAQ"}
	prepared, err := rotation.PrepareRotation(b, 7)
	if err != nil {
		t.Fatal(err)
	}
	var none *CaptchaSiteSecretRotation
	if _, _, _, err := none.decode(prepared); err == nil {
		t.Fatal("a nil rotation decoded a command")
	}
	assertExactDecode(t, prepared, b, func(c identity.Command) error {
		_, event, epoch, err := rotation.decode(c)
		if err == nil && (event == "" || epoch != 7) {
			t.Fatal("a decoded rotation lost its event or epoch")
		}
		return err
	})
}

// The captcha site configuration change command decodes only as the change
// prepared it, field for field.
func TestCaptchaConfigurationChangeDecodeRefusesEachTamperedField(t *testing.T) {
	change, _, _, _ := configurationFixture(t)
	op := identity.CaptchaSiteConfigurationChangeOperation()
	b := identity.CommandBinding{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", CorrelationID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: change.site.config.TenantID, ActorID: "AwMDAwMDAwMDAwMDAwMDAw", ActorKind: authorization.SubjectServiceAccount, RecordID: string(change.site.config.SiteID), OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: 1, PolicyID: change.site.config.PolicyID, PolicyVersion: change.site.config.PolicyVersion}
	prepared, err := change.PrepareChange(b, 7)
	if err != nil {
		t.Fatal(err)
	}
	var none *CaptchaSiteConfigurationChange
	if _, _, _, err := none.decode(prepared); err == nil {
		t.Fatal("a nil change decoded a command")
	}
	assertExactDecode(t, prepared, b, func(c identity.Command) error {
		_, event, epoch, err := change.decode(c)
		if err == nil && (event == "" || epoch != 7) {
			t.Fatal("a decoded change lost its event or epoch")
		}
		return err
	})
}

// The risk policy change command decodes only with each field as the
// authority prepared it and a revision and actor epoch inside their bounds.
func TestRiskPolicyChangeDecodeRefusesEachTamperedField(t *testing.T) {
	config := policyChangeConfig(t)
	a, err := NewRiskPolicyChangeAuthority(config)
	if err != nil {
		t.Fatal(err)
	}
	b := policyChangeBinding(config)
	prepared, err := a.PrepareChange(b, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, event, epoch, before, err := a.decode(prepared); err != nil || event == "" || epoch != 1 || before != 1 {
		t.Fatal("the prepared change did not decode", err, epoch, before)
	}
	last, err := a.PrepareChange(b, ^uint64(0)-1, 7)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, before, err := a.decode(last); err != nil || before != ^uint64(0)-1 {
		t.Fatal("the largest revision did not decode", err)
	}
	text := func(value string) func(*identity.FeatureValue) {
		return func(v *identity.FeatureValue) { *v = identity.FeatureValue{Kind: identity.FeatureText, Text: value} }
	}
	number := func(value uint64) func(*identity.FeatureValue) {
		return func(v *identity.FeatureValue) {
			*v = identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: value}
		}
	}
	other := func(v *identity.FeatureValue) { v.Bytes = bytes.Repeat([]byte{0xee}, len(v.Bytes)) }
	bump := func(v *identity.FeatureValue) { v.Uint64++ }
	foreign := b
	foreign.TenantID = "BgYGBgYGBgYGBgYGBgYGBg"
	foreignSpec, _ := prepared.Feature()
	foreignSpec.Binding = foreign
	foreignCommand, err := identity.NewFeatureCommand(foreignSpec)
	if err != nil {
		t.Fatal(err)
	}
	for name, command := range map[string]identity.Command{
		"another tenant's binding":      foreignCommand,
		"a missing field":               withField(t, prepared, "risk-policy.generation", nil),
		"another before version":        withField(t, prepared, "risk-policy.before-version", bump),
		"another policy version":        withField(t, prepared, "risk-policy.policy-version", bump),
		"other before settings":         withField(t, prepared, "risk-policy.before-settings", other),
		"other settings":                withField(t, prepared, "risk-policy.settings", other),
		"another generation":            withField(t, prepared, "risk-policy.generation", bump),
		"another digest key reference":  withField(t, prepared, "risk-policy.digest-key-reference", text("other-reference")),
		"another digest key generation": withField(t, prepared, "risk-policy.digest-key-generation", bump),
		"revision 0":                    withField(t, prepared, "risk-policy.revision", number(0)),
		"the largest revision plus one": withField(t, prepared, "risk-policy.revision", number(^uint64(0))),
		"actor epoch 0":                 withField(t, prepared, "risk-policy.actor-epoch", number(0)),
		"an unparsable event":           withField(t, prepared, "risk-policy.event-id", text("not-an-event")),
		"the command's own id":          withField(t, prepared, "risk-policy.event-id", text(string(b.CommandID))),
	} {
		if _, _, _, _, err := a.decode(command); err == nil {
			t.Fatal("a tampered policy change decoded", name)
		}
	}
}
