package mfapostgres

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	bearerauth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/session"
)

func deviceCompletionRiskFixture(t testing.TB, scope risk.Context) risk.ProtectedProviderAdmission {
	t.Helper()
	config := risk.PolicyConfig{Version: 3, Limits: risk.VelocityLimits{MaxDimensions: 4, MaxCounters: 16, MaxWindow: time.Hour, MaxLimit: 120, KeyBytes: 64, RetryAfterMax: time.Hour}, Profiles: []risk.Profile{
		{Class: risk.Authentication, Phase: risk.BeforeCredential, Dimensions: []risk.Dimension{risk.TenantDimension, risk.NetworkDimension, risk.DeviceDimension, risk.IdentifierDimension}, Window: 5 * time.Minute, Limit: 10, ThresholdAction: risk.Throttle, EvidenceTTL: 5 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"velocity", "status"}},
		{Class: risk.CredentialMutation, Phase: risk.ReserveWithCommand, Dimensions: []risk.Dimension{risk.TenantDimension, risk.SubjectDimension, risk.SessionDimension, risk.NetworkDimension}, Window: 15 * time.Minute, Limit: 5, ThresholdAction: risk.Deny, EvidenceTTL: 15 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"velocity", "status"}},
		{Class: risk.Privileged, Phase: risk.ReserveWithCommand, Dimensions: []risk.Dimension{risk.TenantDimension, risk.ActorDimension, risk.ResourceDimension, risk.NetworkDimension}, Window: time.Hour, Limit: 20, ThresholdAction: risk.Deny, EvidenceTTL: 15 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"velocity", "status"}},
		{Class: risk.StateNeutralRead, Phase: risk.BeforeReturn, Dimensions: []risk.Dimension{risk.TenantDimension, risk.SubjectOrNetworkDimension}, Window: time.Minute, Limit: 120, ThresholdAction: risk.Throttle, EvidenceTTL: time.Minute, Unknown: risk.StepUpWithIndependentFactor, MaxCounters: 2, RequiredSignals: []string{"velocity", "status"}},
	}}
	policy, err := risk.NewPolicy(config)
	if err != nil {
		t.Fatal(err)
	}
	var sources []risk.Source
	for _, name := range []string{"velocity", "status"} {
		sources = append(sources, risk.Source{Name: name, Version: "fixture-v1", Timeout: time.Second, Read: func(_ context.Context, c risk.Context) (risk.Signal, error) {
			if name == "velocity" {
				t.Fatal("device provider evaluation read native command counters")
			}
			return risk.Signal{Tenant: c.Tenant, Operation: c.Operation, Attempt: c.Attempt, Name: name, State: risk.SignalClean, Trust: risk.ServerVerified, ObservedAt: c.Now, ExpiresAt: c.Now.Add(time.Minute)}, nil
		}})
	}
	evaluator, err := risk.NewEvaluator(risk.EvaluatorConfig{Policy: policy, Clock: func() time.Time { return scope.Now }, Timeout: time.Second, Sources: sources})
	if err != nil {
		t.Fatal(err)
	}
	key, _ := risk.NewEvidenceKey(1, bytes.Repeat([]byte{7}, 32), bytes.Repeat([]byte{8}, 32))
	owner, err := risk.NewProtectedProviderAdmissionCustody(risk.ProtectedProviderAdmissionCustodyConfig{Evaluation: evaluator, ConfigurationID: "device-fixture-v1", Keys: []risk.EvidenceKey{key}})
	if err != nil {
		t.Fatal(err)
	}
	evaluated, err := evaluator.EvaluateProtectedProviders(t.Context(), risk.EvaluateRequest{Context: scope, Phase: risk.NonIssuing})
	if err != nil {
		t.Fatal(err)
	}
	admission, err := owner.Prepare(t.Context(), evaluated, scope)
	if err != nil {
		t.Fatal(err)
	}
	return admission
}

func TestTrustedDeviceCompletionRestoresOnlyFrozenSuccessorDigest(t *testing.T) {
	state, now := deviceCompletionFixture(t)
	c, _ := state.continuation.Bindings()
	b := identity.CommandBinding{TenantID: c.TenantID, CommandID: state.binding.Command.CommandID, AnonymousFlowID: string(c.SourcePreAuthID), ActorID: "login-service", ActorKind: authorization.SubjectServiceAccount, OperationID: "identity.mfa.trusted-device-use", SchemaID: "mfa-trusted-device-use", SchemaVersion: 1, PolicyID: "login", PolicyVersion: 1, CorrelationID: "fixture"}
	state.input.Risk = deviceCompletionRiskFixture(t, risk.Context{Tenant: string(b.TenantID), Operation: risk.Action(b.OperationID), Attempt: string(b.CommandID), Now: now})
	fields, err := state.engine.Fields(b, state.input)
	if err != nil {
		t.Fatal(err)
	}
	op := identity.FeatureOperation{Owner: "identity/mfa", OperationID: b.OperationID, SchemaID: b.SchemaID, SchemaVersion: 1, RecordRequirement: identity.FeatureRecordOmitted, SubjectRequirement: identity.FeatureSubjectAnonymousFlow}
	command, err := identity.NewFeaturePreAuthCommand(identity.FeatureCommandSpec{Binding: b, Operation: op, Fields: fields}, bearerauth.NewBearerCredential(strings.Repeat("A", 43)))
	if err != nil {
		t.Fatal(err)
	}
	restored, err := state.engine.RestoreInput(command, state.input.Device, 1, state.input.Token, state.input.Risk)
	if err != nil || restored.SuccessorToken != (session.Token{}) || restored.restored == nil {
		t.Fatal("native restore required or reconstructed a raw successor", err)
	}
	originalSum := restored.restored.sum
	for _, mode := range []string{"original lookup", "successor key", "missing successor"} {
		t.Run(mode, func(t *testing.T) {
			changed, _ := command.Feature()
			for i := range changed.Fields {
				field := &changed.Fields[i]
				if mode == "original lookup" && field.Name == "device.lookup" {
					field.Value.Bytes = bytes.Repeat([]byte{9}, 32)
				}
				if mode == "successor key" && field.Name == "device.successor-key" {
					field.Value.Uint64 = 3
				}
				if mode == "missing successor" && field.Name == "device.successor" {
					field.Value.Text = ""
				}
			}
			candidate, err := identity.NewFeaturePreAuthCommand(changed, bearerauth.NewBearerCredential(strings.Repeat("A", 43)))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := state.engine.RestoreInput(candidate, state.input.Device, 1, state.input.Token, state.input.Risk); err == nil {
				t.Fatal("changed or incomplete restored device projection admitted")
			}
		})
	}
	key2, _ := session.NewTrustedDeviceLookupKey(2, []byte("fixture-new-independent-device-key-v2"))
	state.engine.config.LookupKeys[2], state.engine.config.CurrentKeyVersion = key2, 2
	state.input = restored
	memory := &deviceUseMemoryStore{}
	receipt, err := completeTrustedDeviceUse(t.Context(), totpAttemptSQL{exec: memory.exec}, state, now)
	if err != nil || memory.successors != 1 || memory.successorKey != 1 || !bytes.Equal(memory.successorDigest, originalSum[:]) || receipt.state != nil {
		t.Fatal("resumed rotation remapped its key/digest or recreated delivery custody", err)
	}
	if _, err := state.engine.RestoreInput(command, state.input.Device, 1, session.Token{}, state.input.Risk); err == nil {
		t.Fatal("restored metadata replaced original device possession")
	}
}
