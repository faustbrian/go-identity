package mfapostgres

import (
	"context"
	"encoding/base64"
	"errors"
	"reflect"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
)

func trustedDeviceRevokeResultReceipt(outcome identity.CommitOutcome) identity.CommandResult {
	effect := trustedDeviceRevokeEffectFixture(1)
	original := identity.CommandResult{Binding: effect.Binding, Outcome: outcome,
		Feature: &identity.FeatureReceipt{Operation: identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.trusted-device-revoke", SchemaID: "mfa-trusted-device-revoke", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}}}
	if outcome == identity.CommitOutcomeCommitted {
		original.AuditEventID = "original-audit"
		original.Feature.BeforeVersion, original.Feature.AfterVersion = 7, 8
	}
	if outcome == identity.CommitOutcomeInProgress {
		original.RetryAfter = time.Second
	}
	return original
}

func TestTrustedDeviceRevokeResultProjectsOriginalTombstonesAndRevision(t *testing.T) {
	for _, count := range []int{1, 100} {
		for _, currentRevision := range []string{"8", "99"} {
			t.Run(strconv.Itoa(count)+"/current-"+currentRevision, func(t *testing.T) {
				original := trustedDeviceRevokeResultReceipt(identity.CommitOutcomeCommitted)
				featureBefore := *original.Feature
				rows := trustedDeviceRevokeResultHistory(count, currentRevision)
				result, err := readTrustedDeviceRevokeResult(t.Context(), trustedDeviceRevokeResultQuery(t, original, rows), original)
				requireTrustedDeviceRevokeProjectedResult(t, result, err, original, uint32(count), identity.RevocationPending, 8)
				if !rows.closed || *original.Feature != featureBefore {
					t.Fatal("result projection retained its rows or modified the authorized original receipt")
				}
			})
		}
	}
	first := trustedDeviceRevokeResultReceipt(identity.CommitOutcomeCommitted)
	first.Feature.BeforeVersion, first.Feature.AfterVersion = 0, 1
	rows := trustedDeviceRevokeResultHistory(1, "42")
	rows.values[0][2] = "1"
	result, err := readTrustedDeviceRevokeResult(t.Context(), trustedDeviceRevokeResultQuery(t, first, rows), first)
	requireTrustedDeviceRevokeProjectedResult(t, result, err, first, 1, identity.RevocationPending, 1)
}

func TestTrustedDeviceRevokeResultWithholdsCountAndDoesNotReadWithoutCommit(t *testing.T) {
	for _, outcome := range []identity.CommitOutcome{identity.CommitOutcomeNotCommitted, identity.CommitOutcomeUnknown, identity.CommitOutcomeConflict, identity.CommitOutcomeInProgress} {
		original := trustedDeviceRevokeResultReceipt(outcome)
		query := func(context.Context, string, ...any) (trustedDeviceRevokeRows, error) {
			t.Fatal("noncommitted receipt attempted a device-history read")
			return nil, errors.New("unexpected read")
		}
		status := identity.RevocationStatus(0)
		if outcome == identity.CommitOutcomeUnknown {
			status = identity.RevocationUnknown
		}
		result, err := readTrustedDeviceRevokeResult(t.Context(), query, original)
		requireTrustedDeviceRevokeProjectedResult(t, result, err, original, 0, status, 0)
		withoutReader, err := readTrustedDeviceRevokeResult(t.Context(), nil, original)
		if err != nil || !reflect.DeepEqual(withoutReader, result) {
			t.Fatal("noncommitted receipt required an unused database reader", err)
		}
	}
}

func TestTrustedDeviceRevokeResultCommittedHistoryMustMatchOriginalReceipt(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*identity.CommandResult, *trustedDeviceRevokeResultRows)
	}{
		{"missing tombstones", func(_ *identity.CommandResult, rows *trustedDeviceRevokeResultRows) { rows.values = nil }},
		{"different original revision", func(_ *identity.CommandResult, rows *trustedDeviceRevokeResultRows) { rows.values[0][2] = "9" }},
		{"different receipt transition", func(receipt *identity.CommandResult, _ *trustedDeviceRevokeResultRows) {
			receipt.Feature.BeforeVersion, receipt.Feature.AfterVersion = 8, 9
		}},
		{"inconsistent row revisions", func(_ *identity.CommandResult, rows *trustedDeviceRevokeResultRows) { rows.values[1][2] = "9" }},
		{"current authority behind original", func(_ *identity.CommandResult, rows *trustedDeviceRevokeResultRows) { rows.values[0][3] = "7" }},
		{"missing current authority", func(_ *identity.CommandResult, rows *trustedDeviceRevokeResultRows) { rows.values[0][3] = "0" }},
		{"malformed current authority", func(_ *identity.CommandResult, rows *trustedDeviceRevokeResultRows) { rows.values[0][3] = "bad" }},
		{"zero original revision", func(_ *identity.CommandResult, rows *trustedDeviceRevokeResultRows) { rows.values[0][2] = "0" }},
		{"malformed original revision", func(_ *identity.CommandResult, rows *trustedDeviceRevokeResultRows) { rows.values[0][2] = "bad" }},
		{"overflowed original revision", func(_ *identity.CommandResult, rows *trustedDeviceRevokeResultRows) {
			rows.values[0][2] = "18446744073709551616"
		}},
		{"untransitioned device version", func(_ *identity.CommandResult, rows *trustedDeviceRevokeResultRows) { rows.values[0][1] = "1" }},
		{"invalid device identity", func(_ *identity.CommandResult, rows *trustedDeviceRevokeResultRows) { rows.values[0][0] = "bad" }},
		{"duplicate original device", func(_ *identity.CommandResult, rows *trustedDeviceRevokeResultRows) {
			rows.values[1][0] = rows.values[0][0]
		}},
		{"oversized original set", func(_ *identity.CommandResult, rows *trustedDeviceRevokeResultRows) {
			rows.values = trustedDeviceRevokeResultHistory(101, "99").values
		}},
		{"scan failure", func(_ *identity.CommandResult, rows *trustedDeviceRevokeResultRows) {
			rows.scanErr = errors.New("private scan diagnostic")
		}},
		{"row failure", func(_ *identity.CommandResult, rows *trustedDeviceRevokeResultRows) {
			rows.rowErr = errors.New("private row diagnostic")
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			original := trustedDeviceRevokeResultReceipt(identity.CommitOutcomeCommitted)
			rows := trustedDeviceRevokeResultHistory(2, "99")
			test.change(&original, rows)
			if original.Validate() != nil {
				t.Fatal("history failure fixture does not retain a valid committed receipt")
			}
			result, err := readTrustedDeviceRevokeResult(t.Context(), trustedDeviceRevokeResultQuery(t, original, rows), original)
			var unavailable identity.UnavailableError
			if !errors.As(err, &unavailable) || !reflect.DeepEqual(result, mfa.TrustedDeviceRevokeResult{}) || !rows.closed {
				t.Fatal("missing or inconsistent committed history fabricated success, leaked details or retained rows", err)
			}
		})
	}
	for _, query := range []trustedDeviceRevokeQuery{nil, func(context.Context, string, ...any) (trustedDeviceRevokeRows, error) {
		return nil, errors.New("private query diagnostic")
	}} {
		result, err := readTrustedDeviceRevokeResult(t.Context(), query, trustedDeviceRevokeResultReceipt(identity.CommitOutcomeCommitted))
		var unavailable identity.UnavailableError
		if !errors.As(err, &unavailable) || !reflect.DeepEqual(result, mfa.TrustedDeviceRevokeResult{}) {
			t.Fatal("unavailable committed history fabricated a native result", err)
		}
	}
}

func TestTrustedDeviceRevokeResultRejectsForeignOrMalformedReceiptBeforeRead(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*identity.CommandResult)
	}{
		{"missing feature", func(r *identity.CommandResult) { r.Feature = nil }},
		{"missing audit", func(r *identity.CommandResult) { r.AuditEventID = "" }},
		{"invalid command", func(r *identity.CommandResult) { r.Binding.CommandID = "invalid" }},
		{"foreign actor", func(r *identity.CommandResult) { r.Binding.ActorID = "other-user" }},
		{"foreign record", func(r *identity.CommandResult) { r.Binding.RecordID = "other-user" }},
		{"foreign feature owner", func(r *identity.CommandResult) { r.Feature.Operation.Owner = "identity/session" }},
		{"sibling operation", func(r *identity.CommandResult) {
			r.Binding.OperationID, r.Feature.Operation.OperationID = "identity.mfa.trusted-device-use", "identity.mfa.trusted-device-use"
		}},
		{"sibling schema", func(r *identity.CommandResult) {
			r.Binding.SchemaID, r.Feature.Operation.SchemaID = "mfa-disable", "mfa-disable"
		}},
		{"future schema", func(r *identity.CommandResult) { r.Binding.SchemaVersion, r.Feature.Operation.SchemaVersion = 2, 2 }},
		{"record omitted", func(r *identity.CommandResult) {
			r.Binding.RecordID, r.Feature.Operation.RecordRequirement = "", identity.FeatureRecordOmitted
			r.Feature.BeforeVersion, r.Feature.AfterVersion = 0, 0
		}},
		{"different version policy", func(r *identity.CommandResult) {
			r.Feature.Operation.VersionPolicy = identity.FeatureVersionSnapshotImport
		}},
		{"invalid outcome", func(r *identity.CommandResult) { r.Outcome = identity.CommitOutcomeInvalid }},
		{"invalid transition", func(r *identity.CommandResult) { r.Feature.AfterVersion = r.Feature.BeforeVersion }},
	} {
		t.Run(test.name, func(t *testing.T) {
			original := trustedDeviceRevokeResultReceipt(identity.CommitOutcomeCommitted)
			test.change(&original)
			query := func(context.Context, string, ...any) (trustedDeviceRevokeRows, error) {
				t.Fatal("malformed or foreign original receipt reached device history")
				return nil, errors.New("unexpected read")
			}
			result, err := readTrustedDeviceRevokeResult(t.Context(), query, original)
			var invalid identity.InvalidInputError
			if !errors.As(err, &invalid) || !reflect.DeepEqual(result, mfa.TrustedDeviceRevokeResult{}) {
				t.Fatal("foreign or malformed receipt became a revocation result", err)
			}
		})
	}
}

func TestTrustedDeviceRevokeResultRejectsMissingOrCanceledContextBeforeRead(t *testing.T) {
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	for _, ctx := range []context.Context{nil, canceled} {
		query := func(context.Context, string, ...any) (trustedDeviceRevokeRows, error) {
			t.Fatal("invalid projection context reached device history")
			return nil, errors.New("unexpected read")
		}
		result, err := readTrustedDeviceRevokeResult(ctx, query, trustedDeviceRevokeResultReceipt(identity.CommitOutcomeCommitted))
		if err == nil || !reflect.DeepEqual(result, mfa.TrustedDeviceRevokeResult{}) || ctx != nil && !errors.Is(err, context.Canceled) {
			t.Fatal("missing or canceled projection context fabricated success or lost cancellation", err)
		}
	}
}

func requireTrustedDeviceRevokeProjectedResult(t *testing.T, result mfa.TrustedDeviceRevokeResult, err error, original identity.CommandResult, count uint32, status identity.RevocationStatus, authority uint64) {
	t.Helper()
	if err != nil || result.Validate() != nil || result.CommandID != original.Binding.CommandID || result.Outcome != original.Outcome || result.Revocation.RevokedCount != count {
		t.Fatal("projection changed original command/outcome or exact changed count", err)
	}
	propagation, err := result.Revocation.Propagation.Bindings()
	if err != nil || propagation.CommandID != original.Binding.CommandID || propagation.Outcome != original.Outcome || propagation.Status != status || propagation.AuthorityVersion != authority {
		t.Fatal("projection replaced original authority, disclosed provisional effects or claimed completed propagation", err)
	}
}

type trustedDeviceRevokeResultRows struct {
	values  [][4]string
	index   int
	closed  bool
	scanErr error
	rowErr  error
}

func trustedDeviceRevokeResultHistory(count int, currentRevision string) *trustedDeviceRevokeResultRows {
	rows := &trustedDeviceRevokeResultRows{}
	for i := 1; i <= count; i++ {
		rows.values = append(rows.values, [4]string{string(trustedDeviceRevokeEffectID(i)), strconv.Itoa(i + 11), "8", currentRevision})
	}
	return rows
}

func trustedDeviceRevokeResultQuery(t *testing.T, original identity.CommandResult, rows *trustedDeviceRevokeResultRows) trustedDeviceRevokeQuery {
	t.Helper()
	return func(_ context.Context, statement string, args ...any) (trustedDeviceRevokeRows, error) {
		t.Helper()
		command, err := base64.RawURLEncoding.DecodeString(string(original.Binding.CommandID))
		if err != nil {
			t.Fatal("invalid original command fixture", err)
		}
		expected := []any{string(original.Binding.TenantID), string(original.Binding.UserID), command}
		if statement != trustedDeviceRevokeHistorySQL || !reflect.DeepEqual(args, expected) {
			t.Fatal("projection did not use the authorized receipt's whole immutable original command scope")
		}
		return rows, nil
	}
}

func (r *trustedDeviceRevokeResultRows) Next() bool {
	if r.closed || r.index == len(r.values) {
		return false
	}
	r.index++
	return true
}

func (r *trustedDeviceRevokeResultRows) Scan(dest ...any) error {
	if r.scanErr != nil {
		return r.scanErr
	}
	if len(dest) != 4 || r.index == 0 || r.index > len(r.values) {
		return errors.New("invalid history scan")
	}
	for i := range dest {
		value, ok := dest[i].(*string)
		if !ok || value == nil {
			return errors.New("invalid history destination")
		}
		*value = r.values[r.index-1][i]
	}
	return nil
}

func (r *trustedDeviceRevokeResultRows) Err() error { return r.rowErr }

func (r *trustedDeviceRevokeResultRows) Close() { r.closed = true }
