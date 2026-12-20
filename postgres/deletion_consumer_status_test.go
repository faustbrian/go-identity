package postgres

import (
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestDeletionCompletionAbsenceIsLocaleOnly(t *testing.T) {
	for _, owner := range identity.DeletionConsumers() {
		if !deletionCompletionStatusAllowed(owner, identity.LifecycleAcknowledgementApplied) {
			t.Fatal("existing applied completion changed", owner)
		}
		if deletionCompletionStatusAllowed(owner, identity.LifecycleAcknowledgementNotApplicable) != (owner == "identity/i18n") {
			t.Fatal("unselected absence interpretation widened another owner", owner)
		}
		for _, status := range []identity.LifecycleAcknowledgementStatus{"", identity.LifecycleAcknowledgementPending, identity.LifecycleAcknowledgementLimited, identity.LifecycleAcknowledgementOutcomeUnknown} {
			if deletionCompletionStatusAllowed(owner, status) {
				t.Fatal("nonterminal consumer observation acknowledged cleanup", owner, status)
			}
		}
	}
}
