package postgres

import (
	"errors"
	"testing"

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
)

func TestPrivacyExportOwnerRejectsUnboundAndUnwiredCustody(t *testing.T) {
	command, _ := captureOriginalPrivacyCommand(t)
	intent, ok := command.RequestPrivacyExport()
	if !ok {
		t.Fatal("original privacy fixture has no intent")
	}
	var owner *PrivacyExportUnitOfWork
	if r, err := owner.Execute(t.Context(), command); err == nil || r.Outcome != identity.CommitOutcomeInvalid {
		t.Fatal("unconfigured owner returned a durable outcome", err)
	}
	if r, err := owner.Recover(t.Context(), creationRecoveryQuery(intent.Binding)); err == nil || r.PrivacyExport != nil {
		t.Fatal("scope-only recovery returned an export", err)
	}
	intent.Proof = capability.Grant{}
	if r, err := owner.RecoverPrivacyExport(t.Context(), intent); err == nil || r.PrivacyExport != nil {
		t.Fatal("unconfigured owner recovered a result", err)
	}
	owner, err := NewPrivacyExportUnitOfWork(&Coordinator{}, PrivacyExportUnitOfWorkConfig{})
	if err == nil || owner != nil {
		t.Fatal("incomplete composition admitted without real owners", err)
	}
}

func TestPrivacyExportOwnerDoesNotExposeScopeOnlyHistory(t *testing.T) {
	owner := &PrivacyExportUnitOfWork{}
	_, err := owner.Recover(t.Context(), identity.RecoveryQuery{})
	var denied identity.ForbiddenError
	if !errors.As(err, &denied) {
		t.Fatal("scope-only path did not deny", err)
	}
}
