package reference

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// The map covers the frozen consumers exactly, and every PostgreSQL consumer
// either names storage to search or says why it needs none.
func TestUserAnonymizationConsumerMapCoversFrozenConsumers(t *testing.T) {
	var ids []string
	for _, entry := range userAnonymizationConsumerMap {
		ids = append(ids, entry.id)
		if entry.composed == nil {
			t.Fatal("consumer has no composition predicate", entry.id)
		}
		if !entry.offPG && len(entry.probes) == 0 && entry.always == "" && entry.unknowable == "" && entry.noProbe == "" {
			t.Fatal("PostgreSQL consumer has no storage probe and no documented reason", entry.id)
		}
		if entry.always != "" && entry.unknowable != "" {
			t.Fatal("consumer is both always composed and unknowable", entry.id)
		}
		for _, namespace := range entry.namespaces {
			if len("golib_migrations_"+namespace) > 63 {
				t.Fatal("ledger name exceeds the PostgreSQL identifier limit", entry.id, namespace)
			}
		}
		for _, probe := range entry.probes {
			if probe.schema == "" || probe.table == "" || !strings.Contains(probe.predicate, "$1") || !strings.Contains(probe.predicate, "$2") {
				t.Fatal("probe does not select the scope's tenant and user", entry.id, probe.table)
			}
		}
	}
	if !slices.Equal(ids, identity.UserAnonymizeConsumers()) {
		t.Fatal("the consumer map differs from the frozen consumers", ids)
	}
}

func TestUserAnonymizationCompositionFollowsConfigurationAndCatalog(t *testing.T) {
	composition := newUserAnonymizationComposition(StoreConfiguration{}, referenceWorkflowProfiles{})
	for _, entry := range userAnonymizationConsumerMap {
		if got := composition.composes(entry.id); got != (entry.always != "") {
			t.Fatal("an empty configuration composed an optional consumer, or dropped a forced one", entry.id, got)
		}
	}
	composition = newUserAnonymizationComposition(StoreConfiguration{Impersonation: &ImpersonationConfiguration{}}, referenceWorkflowProfiles{})
	if !composition.composes("identity/impersonation") || composition.composes("identity/apikey") {
		t.Fatal("configuration did not select exactly its consumer")
	}
	composition.addCatalog([]migrationHistory{{namespace: "identity"}, {namespace: "identity_capability"}})
	if !composition.composes("capability/postgres") || composition.composes("organization") {
		t.Fatal("the catalog did not select exactly the consumer whose history it installs")
	}
	// Password signup writes the email verification ledger in its
	// identity_registration history without any email configuration.
	if composition.composes("identity/email") {
		t.Fatal("identity/email composed before its registration history")
	}
	composition.addCatalog([]migrationHistory{{namespace: "identity_registration"}})
	if !composition.composes("identity/email") {
		t.Fatal("the signup email verification history did not compose identity/email")
	}
	if list := composition.list(); !slices.IsSorted(list) || !slices.Contains(list, "audit") {
		t.Fatal("the recorded list is not the sorted composed set", list)
	}
}

func TestUserAnonymizationCompositionHistory(t *testing.T) {
	h, err := userAnonymizationCompositionHistory()
	if err != nil || h.namespace != userAnonymizationCompositionNamespace || len(h.history) != 1 || h.owners[1] != "identity/postgres" || len(h.guards) != 1 {
		t.Fatal("unexpected composition history", err)
	}
	sql := h.history[0].UpSQL()
	for _, consumer := range identity.UserAnonymizeConsumers() {
		if !strings.Contains(sql, "'"+consumer+"'") {
			t.Fatal("the consumer check omits a frozen consumer", consumer)
		}
	}
	if !strings.HasPrefix(sql, "SET LOCAL lock_timeout='2s';") || !strings.Contains(sql, "EXISTS(SELECT 1 FROM identity.users)") {
		t.Fatal("the composition migration lost its lock bound or its predates marker")
	}
}

// Answers that need no storage read never touch the database, and an
// unreadable ledger row is an answer of false, never a proof.
func TestUserAnonymizationAbsenceRefusesWithoutReading(t *testing.T) {
	composition := newUserAnonymizationComposition(StoreConfiguration{Impersonation: &ImpersonationConfiguration{}}, referenceWorkflowProfiles{})
	absence := userAnonymizationAbsence{composition: composition}
	reads := 0
	read := func(context.Context, string, []any, ...any) error { reads++; return errors.New("unexpected read") }
	for _, consumer := range []string{"identity/session", "identity/oauth", "oauth-server", "identity/impersonation", "unknown"} {
		ok, err := absence.ProveUserAnonymizeConsumerNeverComposed(t.Context(), read, kernel.UserAnonymizeCascadeScope{}, consumer, true)
		if ok || err != nil {
			t.Fatal("a composed, unknowable or unmapped consumer was proven absent", consumer, err)
		}
	}
	if reads != 0 {
		t.Fatal("refusals read the database", reads)
	}
	if _, err := (userAnonymizationAbsence{}).ProveUserAnonymizeConsumerNeverComposed(t.Context(), read, kernel.UserAnonymizeCascadeScope{}, "scim", false); !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("a prover without a composition answered", err)
	}
}
