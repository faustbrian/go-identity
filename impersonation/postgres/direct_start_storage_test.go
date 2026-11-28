package impersonationpostgres

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/impersonation"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestDirectActivationStorageDecodesOriginalReviewerFreeLineage(t *testing.T) {
	for _, state := range []struct {
		status  impersonation.Status
		version int16
	}{{impersonation.StatusActive, 1}, {impersonation.StatusStopped, 2}, {impersonation.StatusRevoked, 2}, {impersonation.StatusExpired, 2}} {
		t.Run(string(state.status), func(t *testing.T) {
			values := directActivationStoredValues()
			values[24], values[25] = string(state.status), state.version
			rows := &directActivationRows{values: [][]any{values}}
			row, err := decodeDirectActivation(t.Context(), rows)
			if err != nil || row.status != state.status || row.version != uint64(state.version) || !row.policy.AllowsDirectActivation() || !rows.closed {
				t.Fatalf("direct lineage decode: status=%q version=%d closed=%t error=%v", row.status, row.version, rows.closed, err)
			}
			if row.tenant != "Tenant-Ä" || row.actor != "Actor.Admin" || row.target != "Target:User" || row.policy.ID() != "Policy.V1" || row.authorityNamespace != "Authority.V1" || row.parentID != "Parent:ABC_123" || row.parentDigest.KeyVersion != 7 || row.derivedDigest.KeyVersion != 9 {
				t.Fatal("stored opaque identities or key versions changed")
			}
			if row.approvalID != "" || row.approver != "" || row.approverVersion != 0 || row.approverAuthorityVersion != 0 || !reflect.DeepEqual(row.scope.Permissions(), []string{"address.read", "profile.read"}) {
				t.Fatal("direct lineage fabricated reviewer evidence or changed canonical scope")
			}
		})
	}
}

func TestDirectActivationStorageRejectsCorruptOrDetachedRows(t *testing.T) {
	for _, test := range []struct {
		name   string
		column int
		value  any
	}{
		{"detached-original", 27, false}, {"positive-original", 26, int16(1)},
		{"approval-command", 3, "AAAAAAAAAAAAAAAAAAAAAw"}, {"reviewer", 6, "Reviewer"},
		{"reviewer-version", 13, "1"}, {"reviewer-authority-version", 14, "1"},
		{"empty-but-present-reviewer", 6, ""}, {"positive-active-version", 25, int16(3)},
		{"active-terminal-version", 25, int16(2)}, {"invalid-state", 24, "requested"},
		{"invalid-tenant", 0, "invalid tenant"}, {"invalid-grant", 1, "invalid"},
		{"command-reuses-grant", 2, "AAAAAAAAAAAAAAAAAAAAAQ"}, {"actor-is-target", 4, "Target:User"},
		{"short-request-digest", 7, []byte{1}}, {"short-parent-digest", 19, []byte{1}}, {"short-derived-digest", 21, []byte{1}},
		{"noncanonical-scope", 8, []byte(`["profile.read","address.read"]`)}, {"invalid-scope", 8, []byte(`null`)},
		{"overflow-policy-version", 10, "18446744073709551616"}, {"zero-actor-version", 11, "0"},
		{"invalid-target-version", 12, "NaN"}, {"zero-parent-version", 17, "0"},
		{"zero-parent-key", 18, "0"}, {"overflow-derived-key", 20, "4294967296"},
		{"invalid-parent-id", 16, "Parent with spaces"}, {"invalid-namespace", 15, "invalid namespace"},
		{"unbounded-expiry", 23, time.Date(2026, 11, 28, 12, 16, 0, 0, time.UTC)},
		{"empty-lifetime", 23, time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)},
		{"submicrosecond-start", 22, time.Date(2026, 11, 28, 12, 0, 0, 1, time.UTC)},
	} {
		t.Run(test.name, func(t *testing.T) {
			values := directActivationStoredValues()
			values[test.column] = test.value
			rows := &directActivationRows{values: [][]any{values}}
			got, err := decodeDirectActivation(t.Context(), rows)
			if !errors.Is(err, identity.UnavailableError{}) || got.tenant != "" || !rows.closed {
				t.Fatalf("corrupt lineage was not rejected with closed rows: %T, closed=%t", err, rows.closed)
			}
		})
	}
}

func TestDirectActivationStorageClosesMissingDuplicateAndFailedRows(t *testing.T) {
	for _, test := range []struct {
		name string
		rows directActivationRows
		want error
	}{
		{"missing", directActivationRows{}, identity.ForbiddenError{}},
		{"duplicate", directActivationRows{values: [][]any{directActivationStoredValues(), directActivationStoredValues()}}, identity.UnavailableError{}},
		{"iteration-failure", directActivationRows{err: errors.New("synthetic read failure")}, identity.UnavailableError{}},
		{"scan-failure", directActivationRows{values: [][]any{{}}}, identity.UnavailableError{}},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := decodeDirectActivation(t.Context(), &test.rows)
			if !errors.Is(err, test.want) || !test.rows.closed {
				t.Fatalf("unexpected row failure: %T, closed=%t", err, test.rows.closed)
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	rows := &directActivationRows{}
	if _, err := decodeDirectActivation(ctx, rows); !errors.Is(err, context.Canceled) || !rows.closed {
		t.Fatal("canceled empty read hid cancellation or leaked rows", err)
	}
}

func TestDirectActivationStorageValidatesBeforeNativeWork(t *testing.T) {
	row, err := decodeDirectActivation(t.Context(), &directActivationRows{values: [][]any{directActivationStoredValues()}})
	if err != nil {
		t.Fatal(err)
	}
	assertInvalidField := func(t *testing.T, err error, field string) {
		t.Helper()
		var invalid identity.InvalidInputError
		if !errors.As(err, &invalid) || invalid.Field != field {
			t.Fatalf("validation error = %T (%v); want InvalidInputError field %q", err, err, field)
		}
	}
	for _, test := range []struct {
		name   string
		change func(*activationRecord)
	}{
		{"positive-policy", func(r *activationRecord) { r.policy, _ = impersonation.NewPolicy(r.policy.ID(), r.policy.Version()) }},
		{"reviewer", func(r *activationRecord) { r.approver = "reviewer" }},
		{"approval-command", func(r *activationRecord) { r.approvalID = "AAAAAAAAAAAAAAAAAAAAAw" }},
		{"reviewer-version", func(r *activationRecord) { r.approverVersion = 1 }},
		{"reviewer-authority", func(r *activationRecord) { r.approverAuthorityVersion = 1 }},
		{"terminal", func(r *activationRecord) { r.status, r.version = impersonation.StatusStopped, 2 }},
		{"positive-version", func(r *activationRecord) { r.version = 3 }},
	} {
		t.Run(test.name, func(t *testing.T) {
			candidate := row
			test.change(&candidate)
			err := insertDirectActivation(t.Context(), kernel.Work{}, candidate, []byte("encrypted synthetic intent"))
			assertInvalidField(t, err, "impersonation_grant")
		})
	}
	for _, payload := range [][]byte{nil, make([]byte, maxStoredPayloadBytes+1)} {
		err := insertDirectActivation(t.Context(), kernel.Work{}, row, payload)
		assertInvalidField(t, err, "impersonation_grant")
	}
	_, err = readDirectActivation(t.Context(), nil, row.tenant, row.derivedDigest)
	assertInvalidField(t, err, "impersonation_grant")

	// Valid metadata passes the storage guard and is rejected by the missing
	// native Work, not misclassified as malformed impersonation metadata.
	err = insertDirectActivation(t.Context(), kernel.Work{}, row, []byte("encrypted synthetic intent"))
	assertInvalidField(t, err, "work")
}

func directActivationStoredValues() []any {
	started := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	return []any{
		"Tenant-Ä", "AAAAAAAAAAAAAAAAAAAAAQ", "AAAAAAAAAAAAAAAAAAAAAg", nil,
		"Actor.Admin", "Target:User", nil, make([]byte, 32), []byte(`["address.read","profile.read"]`), "Policy.V1", "18446744073709551615",
		"11", "12", nil, nil, "Authority.V1", "Parent:ABC_123", "13", "7", make([]byte, 32), "9", make([]byte, 32),
		started, started.Add(2 * time.Minute), "active", int16(1), int16(0), true,
	}
}

type directActivationRows struct {
	values [][]any
	index  int
	err    error
	closed bool
}

func (r *directActivationRows) Next() bool { r.index++; return r.index <= len(r.values) }
func (r *directActivationRows) Err() error { return r.err }
func (r *directActivationRows) Close()     { r.closed = true }
func (r *directActivationRows) Scan(destinations ...any) error {
	values := r.values[r.index-1]
	if len(values) != len(destinations) {
		return errors.New("synthetic column count mismatch")
	}
	for i, destination := range destinations {
		if nullable, ok := destination.(**string); ok {
			if values[i] == nil {
				*nullable = nil
			} else {
				value, ok := values[i].(string)
				if !ok {
					return errors.New("synthetic nullable text type mismatch")
				}
				*nullable = &value
			}
			continue
		}
		if values[i] == nil {
			return errors.New("synthetic unexpected null")
		}
		target, value := reflect.ValueOf(destination).Elem(), reflect.ValueOf(values[i])
		if !value.Type().AssignableTo(target.Type()) {
			return errors.New("synthetic type mismatch")
		}
		target.Set(value)
	}
	return nil
}
