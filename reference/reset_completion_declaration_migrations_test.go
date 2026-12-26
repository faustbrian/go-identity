package reference

import (
	"slices"
	"testing"

	kernel "github.com/faustbrian/go-identity/postgres"
)

// A reset composed first installs the counter history and one widening copy.
// Selecting the reset (then phone) output histories later appends their
// output steps and, after them, a new widening copy of its own, so the
// profile-2 guard they reinstall is widened again on the same database.
func TestResetCompletionDeclarationCopiesFollowEachOutputSelection(t *testing.T) {
	ctx := t.Context()
	base, err := (kernel.MigrationSource{}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	selected := &userAnonymizationState{}
	stores := StoreSet{state: &storeState{features: &featureState{composed: true, retainResetDeclarations: true}}}
	namespaces := func(catalog []migrationHistory) []string {
		out := make([]string, len(catalog))
		for i, h := range catalog {
			out[i] = h.namespace
		}
		return out
	}
	first, err := stores.resetCompletionDeclarationMigrationCatalog(ctx, []migrationHistory{{namespace: "identity", history: base}})
	if err != nil {
		t.Fatal(err)
	}
	if got := namespaces(first); !slices.Equal(got, []string{"identity", "identity_password_change_kernel", resetCompletionDeclarationMigrationNamespace}) {
		t.Fatal("reset alone did not install exactly the counter history and one widening copy", got)
	}
	stores.state.features.userAnonymization = selected
	for _, phone := range []bool{false, true} {
		selected.passwordResetOutputHistory, selected.phoneResetOutputHistory = true, phone
		outputs, err := stores.userAnonymizationPasswordChangeOutputMigrationCatalog(ctx, []migrationHistory{{namespace: "identity", history: base}})
		if err != nil {
			t.Fatal(err)
		}
		later, err := stores.resetCompletionDeclarationMigrationCatalog(ctx, outputs)
		if err != nil {
			t.Fatal(err)
		}
		got := namespaces(later)
		output := slices.Index(got, userAnonymizationPasswordOutputsNamespace)
		widen := slices.Index(got, resetCompletionDeclarationMigrationNamespace)
		resetCopy := slices.Index(got, resetCompletionDeclarationMigrationNamespace+"_reset")
		phoneCopy := slices.Index(got, resetCompletionDeclarationMigrationNamespace+"_phone")
		if output < 0 || widen <= output || resetCopy <= widen || (phoneCopy > resetCopy) != phone || (!phone && phoneCopy >= 0) {
			t.Fatal("a widening copy was not ordered after its output steps", phone, got)
		}
		row := struct{ name string }{"phone output selected later"}
		if !phone {
			row.name = "reset output selected later"
		}
		// The copy installed with the reset alone keeps its exact steps, so
		// only the new copy and output steps run on the existing database.
		for i, h := range later {
			if h.namespace == resetCompletionDeclarationMigrationNamespace && !slices.Equal(h.history, first[2].history) {
				t.Fatal(row.name, "rewrote the installed widening copy", i)
			}
		}
	}
}
