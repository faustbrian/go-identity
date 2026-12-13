package postgres

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestUserAnonymizeMFAOTPInputRequiresBoundedOriginal(t *testing.T) {
	original, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	bounded, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	for _, test := range []struct {
		name     string
		ctx      context.Context
		original identity.CommandID
	}{
		{"nil context", nil, original},
		{"unbounded context", context.WithoutCancel(t.Context()), original},
		{"invalid original", bounded, "invalid"},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := StageUserAnonymizeMFAOTPInputErasure(test.ctx, nil, UserAnonymizeCascadeScope{}, test.original, UserAnonymizeMFAOTPInputSelection{})
			invalid, ok := errors.AsType[identity.InvalidInputError](err)
			if !ok || invalid.Field != "user_anonymize_mfa_otp_input" || got != (UserAnonymizeMFAOTPInputResult{}) {
				t.Fatal("an unbounded or ambiguous request accessed borrowed storage", err)
			}
		})
	}
	cancel()
	got, err := StageUserAnonymizeMFAOTPInputErasure(bounded, nil, UserAnonymizeCascadeScope{}, original, UserAnonymizeMFAOTPInputSelection{})
	if !errors.Is(err, context.Canceled) || got != (UserAnonymizeMFAOTPInputResult{}) {
		t.Fatal("cancellation did not precede storage", err)
	}
}

func mfaOTPInputObservation(t *testing.T) (UserAnonymizeCascadeScope, identity.CommandID, commandObservation, CommandPlan) {
	return mfaOTPInputObservationFor(t, "", "")
}

func mfaOTPInputObservationFor(t *testing.T, tenant identity.TenantID, user identity.UserID) (UserAnonymizeCascadeScope, identity.CommandID, commandObservation, CommandPlan) {
	t.Helper()
	b, p := mfaCompletionPlanFixture(t, "otp-verify")
	// The general OTP codec permits opaque challenge names. Native MFA login
	// uses the original send's canonical command ID (mfa/postgres/otp_send_service.go).
	p.OTP.ChallengeID = "AwMDAwMDAwMDAwMDAwMDAw"
	p.Audits[0].EventType = mfaOTPInputPurpose
	if tenant != "" {
		b.TenantID = tenant
	}
	if user != "" {
		p.MFACompletion.UserID = user
	}
	p.CommandCounters = &CommandCounterPlan{PolicyVersion: 3, Fingerprint: [32]byte{9}}
	spec := identity.FeatureCommandSpec{Binding: b, Operation: p.Feature.Operation, Fields: []identity.FeatureField{
		{Name: "otp.attempt-custody", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: []byte("synthetic-native-attempt")}},
		{Name: "otp.digest-key-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 7}},
		{Name: "counter.prepared-at", Value: identity.FeatureValue{Kind: identity.FeatureTime, Time: time.Unix(1700000000, 0).UTC()}},
		{Name: "counter.key-versions", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: []byte{0, 0, 0, 1}}},
	}}
	command := featureCodecCommand(t, spec)
	claim, err := prepareClaim(command, [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	fp := claimFingerprint([32]byte{1}, claim.canonical)
	plan, err := encodeFeaturePlan(b, fp, p)
	if err != nil {
		t.Fatal(err)
	}
	declaration, err := encodeMFAOTPPreparedMetadata(spec, fp, p)
	if err != nil {
		t.Fatal(err)
	}
	result, err := encodeJournalResult(claim, identity.CommandResult{Binding: b, Outcome: identity.CommitOutcomeCommitted,
		AuditEventID: "mfa-otp-input-audit", Feature: &identity.FeatureReceipt{Operation: spec.Operation}})
	if err != nil {
		t.Fatal(err)
	}
	state, class, profile, version := "committed", "committed", int16(4), int32(1)
	now := time.Unix(1700000000, 0).UTC()
	return UserAnonymizeCascadeScope{TenantID: b.TenantID, UserID: p.MFACompletion.UserID}, b.CommandID,
		commandObservation{tenant: string(b.TenantID), purpose: b.OperationID, scope: claim.safeFields,
			fingerprint: fp[:], fingerprintKeyVersion: 1, state: &state, class: &class,
			preparationProfile: &profile, plan: plan, declaration: declaration, resultVersion: &version, result: result, until: &now, now: now}, p
}

func TestUserAnonymizeMFAOTPInputValidatesAnonymousNativeSubjectAndSafeFinalPlan(t *testing.T) {
	scope, original, observed, expected := mfaOTPInputObservation(t)
	plan, err := validateUserAnonymizeMFAOTPInput(scope, original, observed, false)
	if err != nil || plan.MFACompletion == nil || *plan.MFACompletion != *expected.MFACompletion {
		t.Fatal("original anonymous completion was not bound to native MFA subject", err)
	}
	if bytes.Contains(observed.plan, []byte("otp.attempt-custody")) || bytes.Contains(observed.plan, []byte("synthetic-native-attempt")) {
		t.Fatal("final replay plan retained input wrapper material")
	}
	observed.declaration = bytes.Clone(observed.plan)
	if _, err := validateUserAnonymizeMFAOTPInput(scope, original, observed, true); err != nil {
		t.Fatal("exact disposed declaration was not retryable", err)
	}
	if _, err := validateUserAnonymizeMFAOTPInput(scope, original, observed, false); err == nil {
		t.Fatal("an unmarked final declaration was treated as wrapped input custody")
	}
}

func TestUserAnonymizeMFAOTPInputRejectsUnprovedOriginals(t *testing.T) {
	for _, test := range []struct {
		name   string
		mutate func(*UserAnonymizeCascadeScope, *identity.CommandID, *commandObservation)
	}{
		{"foreign subject", func(s *UserAnonymizeCascadeScope, _ *identity.CommandID, _ *commandObservation) {
			s.UserID = "other-user"
		}},
		{"foreign tenant", func(s *UserAnonymizeCascadeScope, _ *identity.CommandID, _ *commandObservation) {
			s.TenantID = "other-tenant"
		}},
		{"foreign original", func(_ *UserAnonymizeCascadeScope, id *identity.CommandID, _ *commandObservation) {
			*id = "BAQEBAQEBAQEBAQEBAQEBA"
		}},
		{"pending", func(_ *UserAnonymizeCascadeScope, _ *identity.CommandID, o *commandObservation) {
			v := "pending"
			o.state = &v
		}},
		{"aborted", func(_ *UserAnonymizeCascadeScope, _ *identity.CommandID, o *commandObservation) {
			v := "aborted"
			o.state = &v
		}},
		{"other profile", func(_ *UserAnonymizeCascadeScope, _ *identity.CommandID, o *commandObservation) {
			v := int16(3)
			o.preparationProfile = &v
		}},
		{"retired claim", func(_ *UserAnonymizeCascadeScope, _ *identity.CommandID, o *commandObservation) { o.retired = true }},
		{"missing final", func(_ *UserAnonymizeCascadeScope, _ *identity.CommandID, o *commandObservation) { o.plan = nil }},
		{"wrapper as final", func(_ *UserAnonymizeCascadeScope, _ *identity.CommandID, o *commandObservation) {
			o.plan = bytes.Clone(o.declaration)
		}},
		{"truncated wrapper", func(_ *UserAnonymizeCascadeScope, _ *identity.CommandID, o *commandObservation) {
			o.declaration = o.declaration[:len(o.declaration)-1]
		}},
		{"missing fingerprint", func(_ *UserAnonymizeCascadeScope, _ *identity.CommandID, o *commandObservation) { o.fingerprint = nil }},
		{"missing result", func(_ *UserAnonymizeCascadeScope, _ *identity.CommandID, o *commandObservation) { o.result = nil }},
	} {
		t.Run(test.name, func(t *testing.T) {
			scope, original, observed, _ := mfaOTPInputObservation(t)
			test.mutate(&scope, &original, &observed)
			if _, err := validateUserAnonymizeMFAOTPInput(scope, original, observed, false); !errors.As(err, new(identity.ConflictError)) {
				t.Fatal("unproved original input was admitted", err)
			}
		})
	}
}

func TestUserAnonymizeMFAOTPInputRejectsDifferentCanonicalFinalPlan(t *testing.T) {
	scope, original, observed, _ := mfaOTPInputObservation(t)
	binding, _, err := decodeObservedScope(observed.scope)
	if err != nil {
		t.Fatal(err)
	}
	_, declared, err := decodeMFAOTPPreparation(binding, [32]byte(observed.fingerprint), observed.declaration)
	if err != nil {
		t.Fatal(err)
	}
	declared.CommandCounters.Fingerprint[0]++
	observed.plan, err = encodeFeaturePlan(binding, [32]byte(observed.fingerprint), declared)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := validateUserAnonymizeMFAOTPInput(scope, original, observed, false); !errors.As(err, new(identity.ConflictError)) {
		t.Fatal("an independently valid but different final plan admitted wrapper disposal", err)
	}
}
