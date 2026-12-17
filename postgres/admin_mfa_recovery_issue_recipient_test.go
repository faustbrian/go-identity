package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

type issueRecipientRows struct {
	values []any
	reads  int
	err    error
}

func (r *issueRecipientRows) Next() bool {
	r.reads++
	return r.reads == 1 && r.values != nil
}
func (r *issueRecipientRows) Scan(dest ...any) error {
	if r.err != nil {
		return r.err
	}
	for i, value := range r.values {
		reflect.ValueOf(dest[i]).Elem().Set(reflect.ValueOf(value))
	}
	return nil
}
func (r *issueRecipientRows) Err() error { return r.err }
func (*issueRecipientRows) Close()       {}

// Match the bound resolver's stricter comparison without acquiring runtime
// resources; the primary owns real Repository/Work integration execution.
func readAdminMFARecoveryIssueRecipient(selected AdminMFARecoveryIssueChannel, rows recipientRows) (RecipientRecord, error) {
	if selected.validate() != nil {
		return RecipientRecord{}, invalidRecipient()
	}
	record, err := readAdminMFARecoveryIssueRecipientObservation(adminMFARecoveryIssueRecipientQuery(selected), rows)
	if err != nil {
		return RecipientRecord{}, err
	}
	if !adminMFARecoveryIssueRecipientMatches(selected, record) {
		return RecipientRecord{}, identity.ForbiddenError{}
	}
	return record, nil
}

func issueRecipientFixture(t *testing.T, kind identity.IdentifierKind) (AdminMFARecoveryIssueChannel, *issueRecipientRows) {
	t.Helper()
	selected := issueChannelSelectionFixture(t)
	selected.identifier.Kind = kind
	canonical := "Canonical@example.test"
	if kind == identity.IdentifierPhone {
		canonical = "+358401234567"
	}
	now := time.Unix(100, 0).UTC()
	verified := now.Add(-time.Second)
	return selected, &issueRecipientRows{values: []any{
		"tenant", "target", "active", "2", "11", now,
		"verified-channel", string(kind), canonical, "", true, false,
		"3", int16(2), "5", &verified, "7", "13",
	}}
}

func TestAdminMFARecoveryIssueRecipientReadsOnlyApprovedEmailOrPhone(t *testing.T) {
	for _, kind := range []identity.IdentifierKind{identity.IdentifierEmail, identity.IdentifierPhone} {
		selected, rows := issueRecipientFixture(t, kind)
		record, err := readAdminMFARecoveryIssueRecipient(selected, rows)
		if err != nil || record.Suppressed || record.Identifier.ID != selected.identifier.IdentifierID || record.Query.UserID != selected.user || record.Identifier.Kind != kind || record.Identifier.Primary {
			t.Fatal("original approved non-primary channel was not returned", err)
		}
		if record.Identifier.CanonicalValue != rows.values[8] || record.Query.CanonicalValue != rows.values[8] || record.Validate() != nil {
			t.Fatal("canonical address was not derived from primary decoder")
		}
	}
}

func TestAdminMFARecoveryIssueRecipientDeniesChangedOrMissingSelection(t *testing.T) {
	for name, mutate := range map[string]func(*issueRecipientRows){
		"removed":              func(r *issueRecipientRows) { r.values = nil },
		"tenant":               func(r *issueRecipientRows) { r.values[0] = "other" },
		"target":               func(r *issueRecipientRows) { r.values[1] = "other" },
		"identifier":           func(r *issueRecipientRows) { r.values[6] = "other" },
		"kind":                 func(r *issueRecipientRows) { r.values[7] = "phone" },
		"identifier version":   func(r *issueRecipientRows) { r.values[12] = "4" },
		"verification version": func(r *issueRecipientRows) { r.values[14] = "6" },
		"blocked":              func(r *issueRecipientRows) { r.values[2] = "banned" },
		"unverified": func(r *issueRecipientRows) {
			r.values[10] = false
			r.values[13] = int16(1)
			r.values[15] = (*time.Time)(nil)
		},
		"user authority":       func(r *issueRecipientRows) { r.values[16] = "8" },
		"identifier authority": func(r *issueRecipientRows) { r.values[4] = "12" },
		"credential authority": func(r *issueRecipientRows) { r.values[17] = "14" },
		"absent epoch":         func(r *issueRecipientRows) { r.values[17] = "0" },
		"read failure":         func(r *issueRecipientRows) { r.err = errors.New("unavailable") },
	} {
		t.Run(name, func(t *testing.T) {
			selected, rows := issueRecipientFixture(t, identity.IdentifierEmail)
			mutate(rows)
			record, err := readAdminMFARecoveryIssueRecipient(selected, rows)
			if err == nil || record != (RecipientRecord{}) {
				t.Fatal("changed or missing recipient disclosed a channel", err)
			}
		})
	}
}

func TestAdminMFARecoveryIssueInitialRecipientObservesEpochsWithoutRenewingBoundSelection(t *testing.T) {
	for _, kind := range []identity.IdentifierKind{identity.IdentifierEmail, identity.IdentifierPhone} {
		original, rows := issueRecipientFixture(t, kind)
		q := AdminMFARecoveryIssueRecipientQuery{TenantID: "tenant", UserID: "target", IdentifierID: "verified-channel", Kind: kind, IdentifierVersion: 3, VerificationVersion: 5}
		rows.values[4], rows.values[16], rows.values[17] = "41", "43", "47"
		record, err := readAdminMFARecoveryIssueRecipientObservation(q, rows)
		if err != nil || record.IdentifierAuthorityVersion != 41 || record.UserAuthorityVersion != 43 || record.CredentialAuthorityVersion != 47 {
			t.Fatal("initial exact snapshot did not return current positive epochs", err)
		}
		if adminMFARecoveryIssueRecipientMatches(original, record) {
			t.Fatal("initial observation renewed an already-bound selection")
		}
		expected := original.identifier
		expected.User = UserAuthorityAdmission{UserAuthorityVersion: 43, IdentifierAuthorityVersion: 41, CredentialAuthorityVersion: 47}
		frozen, err := NewAdminMFARecoveryIssueChannel(q.TenantID, q.UserID, original.intentDigest, expected)
		if err != nil || !adminMFARecoveryIssueRecipientMatches(frozen, record) {
			t.Fatal("initial snapshot could not freeze original exact selection", err)
		}
		for _, index := range []int{4, 16, 17} {
			_, invalid := issueRecipientFixture(t, kind)
			invalid.values[index] = "0"
			if got, err := readAdminMFARecoveryIssueRecipientObservation(q, invalid); err == nil || got != (RecipientRecord{}) {
				t.Fatal("initial snapshot invented absent epoch")
			}
		}
	}
}

func TestAdminMFARecoveryIssueInitialRecipientQueryIsExactAndRedacted(t *testing.T) {
	s, _ := issueRecipientFixture(t, identity.IdentifierEmail)
	q := adminMFARecoveryIssueRecipientQuery(s)
	for name, mutate := range map[string]func(*AdminMFARecoveryIssueRecipientQuery){
		"tenant":               func(q *AdminMFARecoveryIssueRecipientQuery) { q.TenantID = "" },
		"target":               func(q *AdminMFARecoveryIssueRecipientQuery) { q.UserID = "" },
		"identifier":           func(q *AdminMFARecoveryIssueRecipientQuery) { q.IdentifierID = "" },
		"kind":                 func(q *AdminMFARecoveryIssueRecipientQuery) { q.Kind = identity.IdentifierUsername },
		"identifier version":   func(q *AdminMFARecoveryIssueRecipientQuery) { q.IdentifierVersion = 0 },
		"verification version": func(q *AdminMFARecoveryIssueRecipientQuery) { q.VerificationVersion = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			invalid := q
			mutate(&invalid)
			if invalid.Validate() == nil {
				t.Fatal("incomplete exact query admitted")
			}
			_, rows := issueRecipientFixture(t, identity.IdentifierEmail)
			if got, err := readAdminMFARecoveryIssueRecipientObservation(invalid, rows); err == nil || got != (RecipientRecord{}) || rows.reads != 0 {
				t.Fatal("invalid query reached primary decoder")
			}
		})
	}
	if fmt.Sprintf("%+v", q) != "postgres.AdminMFARecoveryIssueRecipientQuery(redacted)" {
		t.Fatal("query diagnostic disclosed scope")
	}
	if _, err := json.Marshal(q); err == nil {
		t.Fatal("query exported through JSON")
	}
	if _, err := q.MarshalText(); err == nil {
		t.Fatal("query exported through text")
	}
	for _, repo := range []*Repository{nil, {}} {
		if got, err := repo.ObserveAdminMFARecoveryIssueRecipient(context.Background(), q); err == nil || got != (RecipientRecord{}) {
			t.Fatal("unconfigured initial read admitted")
		}
	}
}

func issueRecipientCommandFixture(t *testing.T) (AdminMFARecoveryIssueChannel, RecipientRecord, identity.Command, identity.CommandBinding, FeatureRegistration) {
	t.Helper()
	selected, rows := issueRecipientFixture(t, identity.IdentifierEmail)
	record, err := readAdminMFARecoveryIssueRecipient(selected, rows)
	if err != nil {
		t.Fatal(err)
	}
	_, channelCommand, b, registration := issueChannelCommandFixture(t)
	spec, _ := channelCommand.Feature()
	spec.Fields = append(spec.Fields,
		identity.FeatureField{Name: "admin.mfa.recovery.issue.intent.digest", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: selected.intentDigest[:]}},
		identity.FeatureField{Name: adminMFARecoveryIssueFactorGenerationField, Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 8}},
	)
	command, err := identity.NewFeatureCommand(spec)
	if err != nil {
		t.Fatal(err)
	}
	return selected, record, command, b, registration
}

func TestAdminMFARecoveryIssueRecipientRequiresOriginalIntentAndChannelScope(t *testing.T) {
	s, record, command, b, registration := issueRecipientCommandFixture(t)
	if !adminMFARecoveryIssueRecipientCommandMatches(command, b, registration, s, record) {
		t.Fatal("original scope denied")
	}
	changed := record
	changed.Identifier.Version++
	if adminMFARecoveryIssueRecipientCommandMatches(command, b, registration, s, changed) {
		t.Fatal("changed version admitted")
	}
	changed = record
	changed.Query.CanonicalValue = "new@example.test"
	if adminMFARecoveryIssueRecipientCommandMatches(command, b, registration, s, changed) {
		t.Fatal("changed snapshot address admitted")
	}
	other := s
	other.intentDigest[0]++
	field, err := AdminMFARecoveryIssueChannelField(other)
	if err != nil {
		t.Fatal(err)
	}
	spec, _ := command.Feature()
	for i := range spec.Fields {
		if spec.Fields[i].Name == field.Name {
			spec.Fields[i] = field
		}
	}
	wrong, err := identity.NewFeatureCommand(spec)
	if err != nil {
		t.Fatal(err)
	}
	if adminMFARecoveryIssueRecipientCommandMatches(wrong, b, registration, other, record) {
		t.Fatal("channel digest substituted for canonical intent")
	}
	registration.Contributor.Owner = "identity/session/postgres"
	if adminMFARecoveryIssueRecipientCommandMatches(command, b, registration, s, record) {
		t.Fatal("foreign owner admitted")
	}
}

func TestAdminMFARecoveryIssueRecipientRejectsNoWorkAndUnconfiguredRepository(t *testing.T) {
	s, record, command, _, _ := issueRecipientCommandFixture(t)
	for _, ctx := range []context.Context{nil, context.Background()} {
		if RequireAdminMFARecoveryIssueRecipient(ctx, Work{}, nil, command, s, record) == nil {
			t.Fatal("zero Work admitted recipient")
		}
		for _, repository := range []*Repository{nil, {}} {
			if got, err := repository.ResolveAdminMFARecoveryIssueRecipient(ctx, s); err == nil || got != (RecipientRecord{}) {
				t.Fatal("unconfigured primary read disclosed recipient")
			}
		}
	}
}

func TestAdminMFARecoveryIssueRecipientCannotBorrowAnotherFeatureInvocation(t *testing.T) {
	for _, mode := range []string{"reconstructed", "foreign-owner", "missing-original", "admission-only", "returned", "nil-context"} {
		t.Run(mode, func(t *testing.T) {
			selected, record, command, binding, registration := issueRecipientCommandFixture(t)
			spec, _ := command.Feature()
			owner := &scopeFeatureParticipant{operations: []identity.FeatureOperation{spec.Operation}}
			life := &LifecyclePlan{EventType: "factor.recovery_capability_issued.v1", BeforeVersion: 8, AfterVersion: 8}
			frozen := &admittedKernelPlan{binding: binding, feature: &registration, lifecycle: life, fingerprint: [32]byte{7}}
			reservation := &reservationState{plan: frozen, journal: journalReservation{generation: 3}}
			w := Work{state: &workState{ctx: context.Background(), binding: binding, generation: 3, feature: &registration, lifecycle: &workLifecycle{plan: *life}, featureInvocation: owner, featureApplying: true, featureApplyCommand: &command, execution: &domainExecution{reservation: reservation}}}
			candidate, participant, ctx := command, FeatureExecutionContributor(owner), context.Background()
			switch mode {
			case "reconstructed":
				var err error
				candidate, err = identity.NewFeatureCommand(spec)
				if err != nil {
					t.Fatal(err)
				}
			case "foreign-owner":
				participant = &scopeFeatureParticipant{operations: owner.operations}
			case "missing-original":
				w.state.featureApplyCommand = nil
			case "admission-only":
				w.state.featureApplying = false
			case "returned":
				w.state.featureInvocation = nil
			case "nil-context":
				ctx = nil
			}
			//glippy:ignore nil-flow -- The nil-context case proves a recipient fence cannot be acquired without a valid invocation.
			if err := RequireAdminMFARecoveryIssueRecipient(ctx, w, participant, candidate, selected, record); err == nil || w.state.failed == nil {
				t.Fatal("foreign or fabricated invocation acquired a recipient fence")
			}
		})
	}
}
