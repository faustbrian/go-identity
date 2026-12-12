package postgres

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestDecodeUserAnonymizePasswordMFAOriginBindsFrozenSubjectAndCommand(t *testing.T) {
	binding, command := passwordMFAPlanFixture(t)
	command.MFAContinuation.PolicyVersion = binding.PolicyVersion
	claim := commandSafeFields(binding, &command.Feature.Operation)
	fingerprint := [32]byte{1}
	plan, err := encodeFeaturePlan(binding, fingerprint, command)
	if err != nil {
		t.Fatal(err)
	}
	scope := UserAnonymizeCascadeScope{TenantID: binding.TenantID, UserID: command.MFAContinuation.UserID}
	got, err := decodeUserAnonymizePasswordMFAOrigin(scope, binding.CommandID, binding.OperationID, claim, fingerprint[:], plan)
	want := UserAnonymizePasswordMFAOrigin{Binding: binding, Plan: *command.MFAContinuation}
	if err != nil || got != want {
		t.Fatal("original committed MFA plan lost its frozen binding", err)
	}

	other, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	mixedPolicy := command
	mixedPolicy.MFAContinuation = cloneMFAContinuationPlan(command.MFAContinuation)
	mixedPolicy.MFAContinuation.PolicyVersion++
	mixedPlan, err := encodeFeaturePlan(binding, fingerprint, mixedPolicy)
	if err != nil {
		t.Fatal(err)
	}
	for _, candidate := range []struct {
		name                     string
		scope                    UserAnonymizeCascadeScope
		command                  identity.CommandID
		purpose                  string
		claim, fingerprint, plan []byte
	}{
		{"foreign tenant", UserAnonymizeCascadeScope{TenantID: identity.TenantID(other), UserID: scope.UserID}, binding.CommandID, binding.OperationID, claim, fingerprint[:], plan},
		{"foreign subject", UserAnonymizeCascadeScope{TenantID: scope.TenantID, UserID: identity.UserID(other)}, binding.CommandID, binding.OperationID, claim, fingerprint[:], plan},
		{"different command", scope, other, binding.OperationID, claim, fingerprint[:], plan},
		{"different password mode", scope, binding.CommandID, "identity.username.signin", claim, fingerprint[:], plan},
		{"missing fingerprint", scope, binding.CommandID, binding.OperationID, claim, nil, plan},
		{"missing original claim", scope, binding.CommandID, binding.OperationID, nil, fingerprint[:], plan},
		{"missing original plan", scope, binding.CommandID, binding.OperationID, claim, fingerprint[:], nil},
		{"different frozen policy", scope, binding.CommandID, binding.OperationID, claim, fingerprint[:], mixedPlan},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			result, err := decodeUserAnonymizePasswordMFAOrigin(candidate.scope, candidate.command, candidate.purpose, candidate.claim, candidate.fingerprint, candidate.plan)
			if result != (UserAnonymizePasswordMFAOrigin{}) || !errors.Is(err, identity.ConflictError{}) {
				t.Fatal("nonmatching or incomplete MFA origin returned metadata", err)
			}
		})
	}
}
