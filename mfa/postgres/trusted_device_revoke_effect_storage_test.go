package mfapostgres

import (
	"encoding/base64"
	"math"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
)

func trustedDeviceRevokeEffectFixture(count int) trustedDeviceRevokeEffect {
	binding := identity.CommandBinding{
		CommandID: trustedDeviceRevokeEffectID(1000), TenantID: "tenant-a", UserID: "user-a",
		ActorID: "user-a", ActorKind: authorization.SubjectUser,
		OperationID: "identity.mfa.trusted-device-revoke", SchemaID: "mfa-trusted-device-revoke", SchemaVersion: 1,
		PolicyID: "policy-a", PolicyVersion: 1, CorrelationID: "correlation-a", RecordID: "user-a",
	}
	effect := trustedDeviceRevokeEffect{Binding: binding, AuthorityBefore: 7, AuthorityAfter: 8}
	for i := 1; i <= count; i++ {
		effect.Rows = append(effect.Rows, trustedDeviceRevokeRow{
			TenantID: binding.TenantID, UserID: binding.UserID,
			DeviceID: mfa.TrustedDeviceID(trustedDeviceRevokeEffectID(i)), BeforeVersion: uint64(i + 10), AfterVersion: uint64(i + 11),
		})
	}
	if count == 0 {
		effect.AuthorityAfter = effect.AuthorityBefore
	}
	return effect
}

func trustedDeviceRevokeEffectID(value int) identity.CommandID {
	var raw [16]byte
	raw[0], raw[1] = byte(value>>8), byte(value)
	return identity.CommandID(base64.RawURLEncoding.EncodeToString(raw[:]))
}

func TestTrustedDeviceRevokeEffectReportsExactChangedCountAndIndependentRevision(t *testing.T) {
	for _, count := range []int{1, 100} {
		effect := trustedDeviceRevokeEffectFixture(count)
		if count == 1 {
			effect.DeviceID = effect.Rows[0].DeviceID
		}
		if err := effect.validate(); err != nil {
			t.Fatal("owned exact active-device set rejected", count, err)
		}
		result, err := effect.result(identity.CommitOutcomeCommitted)
		if err != nil || result.Validate() != nil || result.RevokedCount != uint32(count) {
			t.Fatal("committed count differs from exact changed rows", count, err)
		}
		propagation, err := result.Propagation.Bindings()
		if err != nil || propagation.CommandID != effect.Binding.CommandID || propagation.Outcome != identity.CommitOutcomeCommitted || propagation.Status != identity.RevocationPending || propagation.AuthorityVersion != 8 {
			t.Fatal("result substituted a device row version or claimed unproved propagation", err)
		}
	}
	effect := trustedDeviceRevokeEffectFixture(1)
	effect.AuthorityBefore, effect.AuthorityAfter = 0, 1
	result, err := effect.result(identity.CommitOutcomeCommitted)
	if err != nil {
		t.Fatal("first actual revocation cannot establish the initial set revision", err)
	}
	propagation, err := result.Propagation.Bindings()
	if err != nil || propagation.AuthorityVersion != 1 {
		t.Fatal("first actual revocation fabricated a predecessor or skipped its initial revision", err)
	}
}

func TestTrustedDeviceRevokeEffectRefusesPartialAllSelection(t *testing.T) {
	effect := trustedDeviceRevokeEffectFixture(101)
	if err := effect.validate(); err == nil {
		t.Fatal("all-device candidate set above public count bound accepted")
	}
	if _, err := effect.result(identity.CommitOutcomeCommitted); err == nil {
		t.Fatal("oversized all-device selection silently truncated into a completed result")
	}
}

func TestTrustedDeviceRevokeEffectNoChangeHasNoCommittedCountOrRevision(t *testing.T) {
	for _, authority := range []uint64{0, 7} {
		effect := trustedDeviceRevokeEffectFixture(0)
		effect.AuthorityBefore, effect.AuthorityAfter = authority, authority
		if err := effect.validate(); err != nil {
			t.Fatal("unchanged set requires a fabricated authority revision", err)
		}
		if _, err := effect.result(identity.CommitOutcomeCommitted); err == nil {
			t.Fatal("zero changed rows fabricated a committed revocation")
		}
		result, err := effect.result(identity.CommitOutcomeNotCommitted)
		if err != nil || result.Validate() != nil || result.RevokedCount != 0 {
			t.Fatal("known no-op did not retain the noncommitted zero-count result", err)
		}
		propagation, err := result.Propagation.Bindings()
		if err != nil || propagation.Status != 0 || propagation.AuthorityVersion != 0 {
			t.Fatal("known no-op exposed an invalidation observation", err)
		}
	}
}

func TestTrustedDeviceRevokeEffectNoncommittedOutcomesWithholdProvisionalEffect(t *testing.T) {
	effect := trustedDeviceRevokeEffectFixture(2)
	for _, outcome := range []identity.CommitOutcome{
		identity.CommitOutcomeNotCommitted, identity.CommitOutcomeUnknown,
		identity.CommitOutcomeConflict, identity.CommitOutcomeInProgress,
	} {
		result, err := effect.result(outcome)
		if err != nil || result.Validate() != nil || result.Outcome != outcome || result.RevokedCount != 0 {
			t.Fatal("noncommitted observation disclosed provisional changed count", outcome, err)
		}
		propagation, err := result.Propagation.Bindings()
		wantStatus := identity.RevocationStatus(0)
		if outcome == identity.CommitOutcomeUnknown {
			wantStatus = identity.RevocationUnknown
		}
		if err != nil || propagation.CommandID != effect.Binding.CommandID || propagation.Outcome != outcome || propagation.Status != wantStatus || propagation.AuthorityVersion != 0 {
			t.Fatal("noncommitted observation disclosed provisional authority", outcome, err)
		}
	}
	if _, err := effect.result(identity.CommitOutcome(0)); err == nil {
		t.Fatal("undefined command outcome became a revocation result")
	}
}

func TestTrustedDeviceRevokeEffectRejectsForeignRowsAndInexactTargets(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*trustedDeviceRevokeEffect)
	}{
		{"foreign tenant", func(e *trustedDeviceRevokeEffect) { e.Rows[0].TenantID = "other-tenant" }},
		{"foreign user", func(e *trustedDeviceRevokeEffect) { e.Rows[0].UserID = "other-user" }},
		{"different actor", func(e *trustedDeviceRevokeEffect) { e.Binding.ActorID = "other-user" }},
		{"different record", func(e *trustedDeviceRevokeEffect) { e.Binding.RecordID = "other-user" }},
		{"different operation", func(e *trustedDeviceRevokeEffect) { e.Binding.OperationID = "identity.mfa.disable" }},
		{"different schema", func(e *trustedDeviceRevokeEffect) { e.Binding.SchemaID = "mfa-disable" }},
		{"different schema version", func(e *trustedDeviceRevokeEffect) { e.Binding.SchemaVersion = 2 }},
		{"missing command", func(e *trustedDeviceRevokeEffect) { e.Binding.CommandID = "" }},
		{"different target", func(e *trustedDeviceRevokeEffect) { e.DeviceID = mfa.TrustedDeviceID(trustedDeviceRevokeEffectID(999)) }},
		{"invalid target", func(e *trustedDeviceRevokeEffect) { e.DeviceID = "invalid-device" }},
		{"duplicate device", func(e *trustedDeviceRevokeEffect) { e.Rows = append(e.Rows, e.Rows[0]) }},
		{"invalid device", func(e *trustedDeviceRevokeEffect) { e.Rows[0].DeviceID = "invalid-device" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			effect := trustedDeviceRevokeEffectFixture(1)
			test.change(&effect)
			if err := effect.validate(); err == nil {
				t.Fatal("inexact candidate accepted as an owned revocation")
			}
			if _, err := effect.result(identity.CommitOutcomeCommitted); err == nil {
				t.Fatal("inexact candidate produced a committed result")
			}
		})
	}
	effect := trustedDeviceRevokeEffectFixture(2)
	effect.DeviceID = effect.Rows[0].DeviceID
	if err := effect.validate(); err == nil {
		t.Fatal("one-device selector accepted multiple changed devices")
	}
}

func TestTrustedDeviceRevokeEffectRequiresActualMonotonicSetAndRowChanges(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*trustedDeviceRevokeEffect)
	}{
		{"zero set revision", func(e *trustedDeviceRevokeEffect) { e.AuthorityBefore, e.AuthorityAfter = 0, 0 }},
		{"unchanged set revision", func(e *trustedDeviceRevokeEffect) { e.AuthorityAfter = e.AuthorityBefore }},
		{"skipped set revision", func(e *trustedDeviceRevokeEffect) { e.AuthorityAfter = e.AuthorityBefore + 2 }},
		{"overflowed set revision", func(e *trustedDeviceRevokeEffect) { e.AuthorityBefore, e.AuthorityAfter = math.MaxUint64, 0 }},
		{"zero row revision", func(e *trustedDeviceRevokeEffect) { e.Rows[0].BeforeVersion, e.Rows[0].AfterVersion = 0, 1 }},
		{"unchanged row revision", func(e *trustedDeviceRevokeEffect) { e.Rows[0].AfterVersion = e.Rows[0].BeforeVersion }},
		{"skipped row revision", func(e *trustedDeviceRevokeEffect) { e.Rows[0].AfterVersion = e.Rows[0].BeforeVersion + 2 }},
		{"overflowed row revision", func(e *trustedDeviceRevokeEffect) {
			e.Rows[0].BeforeVersion, e.Rows[0].AfterVersion = math.MaxUint64, 0
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			effect := trustedDeviceRevokeEffectFixture(1)
			test.change(&effect)
			if err := effect.validate(); err == nil {
				t.Fatal("unproved authority or row transition accepted")
			}
		})
	}
	effect := trustedDeviceRevokeEffectFixture(0)
	effect.AuthorityAfter++
	if err := effect.validate(); err == nil {
		t.Fatal("zero changed rows advanced set authority")
	}
}
