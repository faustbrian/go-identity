package postgres

import (
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestResetRequestCaptchaPreparationRequiresItsOriginalSignedUse(t *testing.T) {
	b, legacy, _ := resetIssuanceFixture(t)
	operation := PasswordResetRequestCaptchaOperation()
	if operation.OperationID != legacy.Feature.Operation.OperationID || operation.SchemaID == legacy.Feature.Operation.SchemaID {
		t.Fatal("selected reset changed public action or aliased the ordinary journal schema")
	}
	b.SchemaID = operation.SchemaID
	original := legacy
	original.Lifecycle = &LifecyclePlan{EventType: "password.reset.requested.v1"}
	registration := *legacy.Feature
	registration.Operation = operation
	original.Feature = &registration
	issueID, err := PasswordResetRequestCaptchaIssuanceID(b)
	if err != nil || issueID == b.CommandID {
		t.Fatal("could not derive distinct original CAPTCHA issuance", err)
	}
	_, evidence := captchaUsePlanFixture(t)
	final := original
	final.CaptchaEvidence = cloneCaptchaEvidencePlan(evidence.CaptchaEvidence)
	final.CaptchaEvidence.IssuanceCommandID = string(issueID)
	final.Contributors = append(append([]ContributorDescriptor(nil), original.Contributors...),
		ContributorDescriptor{Owner: "identity/risk/postgres", ContractID: "identity.risk.store", Version: 1})
	if !preparationRetainsDeclaration(original) || !preparationFinalDeclaration(b, original, final) {
		t.Fatal("selected reset could not finalize its CAPTCHA-only outcome for a suppressed recipient")
	}
	for _, plan := range []CommandPlan{original, final} {
		wire, err := encodeFeaturePlan(b, [32]byte{1}, plan)
		if err != nil {
			t.Fatal("selected declaration could not be retained", err)
		}
		decoded, err := decodeFeaturePlan(b, [32]byte{1}, wire)
		if err != nil || decoded.Feature.Operation != operation || (decoded.CaptchaEvidence == nil) != (plan.CaptchaEvidence == nil) {
			t.Fatal("selected reset preparation and evidence did not survive journal decode", err)
		}
	}
	for name, change := range map[string]func(*CommandPlan){
		"selected evidence removed": func(z *CommandPlan) { z.CaptchaEvidence = nil },
		"different issuance":        func(z *CommandPlan) { z.CaptchaEvidence.IssuanceCommandID = "AgICAgICAgICAgICAgICAg" },
		"risk participant omitted":  func(z *CommandPlan) { z.Contributors = z.Contributors[:len(z.Contributors)-1] },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := final
			candidate.CaptchaEvidence = cloneCaptchaEvidencePlan(final.CaptchaEvidence)
			if candidate.CaptchaEvidence.IssuanceCommandID == "AgICAgICAgICAgICAgICAg" {
				t.Fatal("test requires distinct issuance")
			}
			change(&candidate)
			if preparationFinalDeclaration(b, original, candidate) {
				t.Fatal("selected preparation lost exact signed custody or its native participant")
			}
		})
	}
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: b, Operation: operation})
	if err != nil {
		t.Fatal(err)
	}
	if reservation, _, err := (&Coordinator{}).ReserveCommand(t.Context(), b, command, original); err == nil || reservation.state != nil {
		t.Fatal("selected reset obtained a reservation without its protected preparation")
	}
}

func TestResetRequestCaptchaObservesOriginalUnattachedPreparation(t *testing.T) {
	b, initial, _ := resetIssuanceFixture(t)
	op := PasswordResetRequestCaptchaOperation()
	registration := *initial.Feature
	registration.Operation = op
	initial.Feature = &registration
	initial.Lifecycle = &LifecyclePlan{EventType: "password.reset.requested.v1"}
	b.SchemaID = op.SchemaID
	fingerprint := [32]byte{1}
	declaration, err := encodeFeaturePlan(b, fingerprint, initial)
	if err != nil {
		t.Fatal(err)
	}
	claim, err := prepareClaim(featureCodecCommand(t, identity.FeatureCommandSpec{Binding: b, Operation: op}), fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)
	until, state, profile := now.Add(time.Second), "pending", int16(4)
	obs := commandObservation{tenant: string(b.TenantID), purpose: b.OperationID, scope: claim.safeFields,
		fingerprint: fingerprint[:], state: &state, until: &until, now: now, preparationProfile: &profile, declaration: declaration}
	q, _ := queryInputs(b)
	receipt, err := commandReceipt(q, obs, nil)
	if err != nil || receipt.Outcome != identity.CommitOutcomeInProgress || receipt.Binding != b {
		t.Fatal("an unattached reset observed as anything but in progress", err)
	}
	for _, historicalState := range []string{"pending", "aborted"} {
		stored := obs
		stored.state, stored.preparationProfile, stored.declaration = &historicalState, nil, nil
		var unavailable identity.UnavailableError
		if err := readObservedCounterPreparation(t.Context(), lostPreparationSnapshotReader{}, nil, &stored); !errors.As(err, &unavailable) {
			t.Errorf("the second snapshot was not observed for unattached %s command: %v", historicalState, err)
		}
	}
}

func TestResetRequestCaptchaPreservesOriginalRequestFields(t *testing.T) {
	b, _, _ := resetIssuanceFixture(t)
	op := PasswordResetRequestCaptchaOperation()
	b.SchemaID = op.SchemaID
	intent := identity.FeatureField{Name: "request.intent", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: []byte{1, 2}}}
	config := identity.FeatureField{Name: "request.configuration", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "reset-config"}}
	captcha := identity.FeatureField{Name: "captcha.use-signature", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: []byte{3, 4}}}
	build := func(fields ...identity.FeatureField) identity.Command {
		t.Helper()
		command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: b, Operation: op, Fields: fields})
		if err != nil {
			t.Fatal(err)
		}
		return command
	}
	original, restored := build(intent, config), build(intent, config, captcha)
	if !sameResetRequestCaptchaIntent(original, restored) {
		t.Fatal("original request did not retain its exact fields when evidence was attached")
	}
	changed := intent
	changed.Value.Bytes = []byte{1, 3}
	if sameResetRequestCaptchaIntent(original, build(changed, config, captcha)) ||
		sameResetRequestCaptchaIntent(original, build(intent, captcha)) ||
		sameResetRequestCaptchaIntent(restored, restored) {
		t.Fatal("changed or already attached request was treated as the original intent")
	}
}
