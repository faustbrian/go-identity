package risk

import (
	"bytes"
	"context"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// clockOffsets puts the database clock 100ms behind and 2s ahead of the
// application clock (both admitted), and beyond identity.MaximumStampLead on
// either side (refused where a stamp would lead the judging clock).
var clockOffsets = []struct {
	name     string
	database time.Duration
}{
	{"database 100ms behind", -100 * time.Millisecond},
	{"database 2s ahead", 2 * time.Second},
}

// Phone evidence is prepared on the application clock, issued at database
// time, prechecked on the application clock and rechecked at database time.
func TestPhoneEvidenceAcrossApplicationAndDatabaseClocks(t *testing.T) {
	for _, tc := range clockOffsets {
		t.Run(tc.name, func(t *testing.T) {
			now := testContext().Now
			database := now.Add(tc.database)
			var record EvidenceRecord
			executor := evidenceExecutor{resolve: missingEvidence, execute: func(_ context.Context, issue EvidenceIssue) (EvidenceExecution, error) {
				var err error
				if record, err = issue.Materialize(database); err != nil {
					t.Fatal("database issuance across clocks denied", err)
				}
				return NewEvidenceExecution(issue.Intent(), EvidenceCommitted, record)
			}}
			config := issuerConfig(t, &now, executor)
			issuer, err := NewPhoneEvidenceIssuer(config)
			if err != nil {
				t.Fatal(err)
			}
			original := issuanceRequest()
			result, err := issuer.Evaluate(context.Background(), original)
			if err != nil || result.Outcome != EvidenceCommitted {
				t.Fatal("evidence across clocks not committed", result.Outcome, err)
			}
			request := EvidenceUseRequest{CommandID: "AgICAgICAgICAgICAgICAg", Actor: "phone-service", Recovery: original.Recovery, Reference: record.Reference}
			use, err := issuer.PrecheckUse(context.Background(), original, request, record)
			if err != nil {
				t.Fatal("application precheck of a database IssuedAt denied", err)
			}
			claim, err := config.Keys[0].RestoreUse(use.Prepared())
			if err != nil {
				t.Fatal("use declaration across clocks did not restore", err)
			}
			if err := claim.Validate(database); err != nil {
				t.Fatal("database recheck of an application CheckedAt denied", err)
			}
			if _, err := issuer.RecheckUse(original, use.Prepared(), database); err != nil {
				t.Fatal("database RecheckUse across clocks denied", err)
			}
			if _, err := issuer.PrepareUseCounters(original, use.Prepared(), database); err != nil {
				t.Fatal("database use counters across clocks denied", err)
			}
		})
	}
	t.Run("beyond the maximum stamp lead", func(t *testing.T) {
		now := testContext().Now
		var record EvidenceRecord
		executor := evidenceExecutor{resolve: missingEvidence, execute: func(_ context.Context, issue EvidenceIssue) (EvidenceExecution, error) {
			if _, err := issue.Materialize(now.Add(-identity.MaximumStampLead - time.Microsecond)); err == nil {
				t.Fatal("database issuance beyond the stamp lead admitted")
			}
			var err error
			record, err = issue.Materialize(now)
			if err != nil {
				t.Fatal(err)
			}
			return NewEvidenceExecution(issue.Intent(), EvidenceCommitted, record)
		}}
		config := issuerConfig(t, &now, executor)
		issuer, err := NewPhoneEvidenceIssuer(config)
		if err != nil {
			t.Fatal(err)
		}
		original := issuanceRequest()
		if _, err := issuer.Evaluate(context.Background(), original); err != nil {
			t.Fatal(err)
		}
		request := EvidenceUseRequest{CommandID: "AgICAgICAgICAgICAgICAg", Actor: "phone-service", Recovery: original.Recovery, Reference: record.Reference}
		use, err := issuer.PrecheckUse(context.Background(), original, request, record)
		if err != nil {
			t.Fatal(err)
		}
		claim, err := config.Keys[0].RestoreUse(use.Prepared())
		if err != nil {
			t.Fatal(err)
		}
		if claim.Validate(now.Add(-identity.MaximumStampLead-time.Microsecond)) == nil {
			t.Fatal("database recheck beyond the stamp lead admitted")
		}
		behind := now.Add(-identity.MaximumStampLead - time.Microsecond)
		late, err := NewPhoneEvidenceIssuer(issuerConfig(t, &behind, executor))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := late.PrecheckUse(context.Background(), original, request, record); err == nil {
			t.Fatal("application precheck beyond the stamp lead admitted")
		}
	})
}

func TestPasskeySignupCounterAcrossClocks(t *testing.T) {
	key, _ := NewCounterDigestKey(1, bytes.Repeat([]byte{73}, 32))
	policy, err := NewCommandCounterPolicy(CommandCounterPolicyConfig{Policy: testPolicy(t), Keys: []CounterDigestKey{key}})
	if err != nil {
		t.Fatal(err)
	}
	now := testContext().Now.UTC().Truncate(time.Microsecond)
	subject := Subject{Network: "127.0.0.1", Device: "signup-browser"}
	scope := Context{Tenant: "tenant", Operation: "identity.passkey.register-options", Attempt: "signup-one"}
	command, err := policy.PreparePasskeySignup(scope, subject, "original-browser", now)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range clockOffsets {
		if err := policy.ValidatePasskeySignup(command, scope, subject, "original-browser", now.Add(tc.database)); err != nil {
			t.Fatal(tc.name, "denied", err)
		}
	}
	if policy.ValidatePasskeySignup(command, scope, subject, "original-browser", now.Add(-identity.MaximumStampLead-time.Microsecond)) == nil {
		t.Fatal("database time beyond the stamp lead admitted")
	}
}

func TestPasskeyCaptchaBridgeValidateAcrossClocks(t *testing.T) {
	f := newPasskeyCaptchaBridgeFixture(t)
	bridge, err := f.custody.BindPasskeySigninCaptcha(f.use, f.flow, f.command, f.assertion)
	if err != nil {
		t.Fatal(err)
	}
	checked := bridge.Prepared().Use.CheckedAt.Truncate(time.Microsecond)
	for _, tc := range clockOffsets {
		if err := bridge.Validate(f.command, checked.Add(tc.database)); err != nil {
			t.Fatal(tc.name, "denied", err)
		}
	}
	if bridge.Validate(f.command, checked.Add(-identity.MaximumStampLead-time.Microsecond)) == nil {
		t.Fatal("database time beyond the stamp lead admitted")
	}
}
