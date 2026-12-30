package postgres

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk"
)

// captchaUseCommandWithAliases maps the use fixture's protected command
// with an original issue under the given replay key versions.
func captchaUseCommandWithAliases(t *testing.T, versions ...uint32) (identity.Command, risk.EvidenceKey) {
	t.Helper()
	flow := captchaFlowFixture()
	now := time.Date(2026, 10, 6, 12, 0, 0, 0, time.UTC)
	issue, key, cfg := captchaConfiguredFixture(t, flow, now, versions...)
	record, err := issue.Materialize(now.Add(time.Microsecond))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Clock = func() time.Time { return now.Add(2 * time.Microsecond) }
	issuer, err := risk.NewCaptchaEvidenceIssuer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	f, err := risk.NewFlowContext(flow)
	if err != nil {
		t.Fatal(err)
	}
	b := captchaCommandBinding(issue.Prepared())
	b.CommandID, b.OperationID, b.RecordID, b.PolicyVersion = "AgICAgICAgICAgICAgICAg", string(flow.Operation), "protected-target", 17
	b.SchemaID, b.SchemaVersion = "protected-fixture-v1", 1
	op := identity.FeatureOperation{Owner: "identity/password", OperationID: b.OperationID, SchemaID: b.SchemaID, SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectAnonymousFlow}
	use, err := issuer.PrecheckUse(context.Background(), issue, risk.CaptchaEvidenceUseRequest{CommandID: string(b.CommandID), Actor: string(b.ActorID), Flow: f, Reference: record.Reference}, record)
	if err != nil {
		t.Fatal(err)
	}
	command, _, err := MapCaptchaUse(use, identity.FeatureCommandSpec{Binding: b, Operation: op, Fields: []identity.FeatureField{uintField("expected-version", 4), textField("target", "protected-target")}})
	if err != nil {
		t.Fatal(err)
	}
	return command, key
}

// A captcha use command restores with one or sixteen original aliases and
// one or sixteen keys, and refuses a short use digest or signature and a
// checked-at instant written in another zone.
func TestRestoreCaptchaUseCommandLimits(t *testing.T) {
	command, key := captchaUseCommandWithAliases(t, 1)
	for name, keys := range map[string][]risk.EvidenceKey{"one key": {key}, "16 keys": slices.Repeat([]risk.EvidenceKey{key}, 16)} {
		if _, err := restoreCaptchaUseCommand(command, keys, 3); err != nil {
			t.Fatal("one original alias with", name, "was refused", err)
		}
	}
	sixteen, sixteenKey := captchaUseCommandWithAliases(t, 16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1)
	if _, err := restoreCaptchaUseCommand(sixteen, []risk.EvidenceKey{sixteenKey}, 3); err != nil {
		t.Fatal("16 original aliases were refused", err)
	}
	short := func(v *identity.FeatureValue) { v.Bytes = v.Bytes[:31] }
	zoned := func(v *identity.FeatureValue) {
		at, err := time.Parse(time.RFC3339Nano, v.Text)
		if err != nil {
			t.Fatal(err)
		}
		v.Text = at.In(time.FixedZone("plus-two", 2*60*60)).Format(time.RFC3339Nano)
	}
	for name, altered := range map[string]identity.Command{
		"a short use digest":     withField(t, command, "captcha.use-evidence", short),
		"a short use signature":  withField(t, command, "captcha.use-signature", short),
		"a checked-at in +02:00": withField(t, command, "captcha.use-checked-at", zoned),
	} {
		if _, err := restoreCaptchaUseCommand(altered, []risk.EvidenceKey{key}, 3); !errors.Is(err, risk.ErrInvalidEvidenceExecution) {
			t.Fatal("the captcha use restored", name, err)
		}
	}
}
