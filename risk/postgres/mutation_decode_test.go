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
// dropped when change is nil, or added when absent.
func withField(t *testing.T, c identity.Command, name string, change func(*identity.FeatureValue)) identity.Command {
	t.Helper()
	s, ok := c.Feature()
	if !ok {
		t.Fatal("not a feature command")
	}
	i := slices.IndexFunc(s.Fields, func(f identity.FeatureField) bool { return f.Name == name })
	switch {
	case change == nil:
		s.Fields = slices.Delete(s.Fields, i, i+1)
	case i < 0:
		var v identity.FeatureValue
		change(&v)
		s.Fields = append(s.Fields, identity.FeatureField{Name: name, Value: v})
	default:
		change(&s.Fields[i].Value)
	}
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
	if _, event, epoch, err := rotation.decode(prepared); err != nil || event == "" || epoch != 7 {
		t.Fatal("the prepared rotation did not decode", err, epoch)
	}
	text := func(value string) func(*identity.FeatureValue) {
		return func(v *identity.FeatureValue) { *v = identity.FeatureValue{Kind: identity.FeatureText, Text: value} }
	}
	number := func(value uint64) func(*identity.FeatureValue) {
		return func(v *identity.FeatureValue) {
			*v = identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: value}
		}
	}
	renamed := func(from, to string) identity.Command {
		s, _ := prepared.Feature()
		for i := range s.Fields {
			if s.Fields[i].Name == from {
				s.Fields[i].Name = to
			}
		}
		c, err := identity.NewFeatureCommand(s)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	foreign := b
	foreign.TenantID = "BgYGBgYGBgYGBgYGBgYGBg"
	foreignSpec, _ := prepared.Feature()
	foreignSpec.Binding = foreign
	foreignCommand, err := identity.NewFeatureCommand(foreignSpec)
	if err != nil {
		t.Fatal(err)
	}
	var none *CaptchaSiteSecretRotation
	if _, _, _, err := none.decode(prepared); err == nil {
		t.Fatal("a nil rotation decoded a command")
	}
	for name, command := range map[string]identity.Command{
		"another tenant's binding":    foreignCommand,
		"an extra trailing field":     withField(t, prepared, "site.zzz", text("extra")),
		"another provider":            withField(t, prepared, "site.provider", text("other-provider")),
		"revision 2":                  withField(t, prepared, "site.revision", number(2)),
		"another verifier commitment": withField(t, prepared, "site.verifier-before", func(v *identity.FeatureValue) { v.Bytes = bytes.Repeat([]byte{0xee}, 32) }),
		"a renamed field":             renamed("site.revision", "site.revisioo"),
		"a zero actor epoch":          withField(t, prepared, "site.actor-epoch", number(0)),
		"an event as a number":        withField(t, prepared, "site.event-id", number(1)),
		"an unparsable event":         withField(t, prepared, "site.event-id", text("not-an-event")),
		"the command's own id":        withField(t, prepared, "site.event-id", text(string(b.CommandID))),
		"a missing field":             withField(t, prepared, "site.revision", nil),
	} {
		if _, _, _, err := rotation.decode(command); err == nil {
			t.Fatal("a tampered rotation command decoded", name)
		}
	}
}
