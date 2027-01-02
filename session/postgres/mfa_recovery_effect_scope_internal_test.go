package postgres

import (
	"bytes"
	"math"
	"strconv"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

type mfaEffectScope struct {
	b identity.CommandBinding
	f kernel.FeatureRegistration
	l kernel.LifecyclePlan
}

func mfaEffectScopeFor(operation, schema, event, record string) mfaEffectScope {
	b := identity.CommandBinding{TenantID: "tenant-a", UserID: "user-a", ActorID: "user-a", ActorKind: authorization.SubjectUser, CommandID: "AAAAAAAAAAAAAAAAAAAABA", OperationID: operation, SchemaID: schema, SchemaVersion: 1, RecordID: record, PolicyID: "mfa", PolicyVersion: 1}
	f := kernel.FeatureRegistration{
		Contributor: kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1},
		Operation:   identity.FeatureOperation{Owner: "identity/mfa", OperationID: operation, SchemaID: schema, SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired},
	}
	return mfaEffectScope{b: b, f: f, l: kernel.LifecyclePlan{EventType: event, BeforeVersion: 7, AfterVersion: 8}}
}

// Every conjunct of a variant's scope must hold on its own: each row breaks
// exactly one and the variant must refuse it, while its exact scope, at both
// version bounds, is accepted.
func TestMFASessionEffectScopesRequireEveryConjunct(t *testing.T) {
	const enrollment = "AAAAAAAAAAAAAAAAAAAACA"
	variants := []struct {
		name   string
		effect *MFARecoverySessionEffect
		scopes []mfaEffectScope
	}{
		{"recovery regeneration", &MFARecoverySessionEffect{}, []mfaEffectScope{
			mfaEffectScopeFor("identity.mfa.recovery-regenerate", "mfa-recovery-regenerate", "factor.recovery-regenerated.v1", "user-a"),
		}},
		{"factor update", &MFARecoverySessionEffect{factorManagement: true}, []mfaEffectScope{
			mfaEffectScopeFor("identity.mfa.factor-update", "mfa-factor-update", "factor.updated.v1", "user-a"),
			mfaEffectScopeFor("identity.mfa.factor-update", "mfa-factor-update", "factor.removed.v1", "user-a"),
			mfaEffectScopeFor("identity.mfa.factor-update", "mfa-security-key-remove", "factor.removed.v1", "user-a"),
		}},
		{"disable", &MFARecoverySessionEffect{disable: true}, []mfaEffectScope{
			mfaEffectScopeFor("identity.mfa.disable", "mfa-disable", "factor.removed.v1", "user-a"),
			mfaEffectScopeFor("identity.mfa.disable", "mfa-security-key-disable", "factor.removed.v1", "user-a"),
		}},
		{"TOTP replacement", &MFARecoverySessionEffect{replacement: true}, []mfaEffectScope{
			mfaEffectScopeFor("identity.mfa.totp-verify", "mfa-totp-enrollment-confirm", "factor.enrolled.v1", enrollment),
		}},
	}
	breaks := map[string]func(*mfaEffectScope){
		"schema version": func(s *mfaEffectScope) { s.b.SchemaVersion = 2 },
		"operation":      func(s *mfaEffectScope) { s.b.OperationID = "identity.mfa.enable" },
		"schema":         func(s *mfaEffectScope) { s.b.SchemaID = "mfa-enable" },
		"record": func(s *mfaEffectScope) {
			// A replacement's record is its enrollment, every other one the user.
			if s.b.RecordID == string(s.b.UserID) {
				s.b.RecordID = "AAAAAAAAAAAAAAAAAAAADA"
			} else {
				s.b.RecordID = string(s.b.UserID)
			}
		},
		"operation owner":          func(s *mfaEffectScope) { s.f.Operation.Owner = "identity/session" },
		"operation record rule":    func(s *mfaEffectScope) { s.f.Operation.RecordRequirement = identity.FeatureRecordOmitted },
		"operation schema version": func(s *mfaEffectScope) { s.f.Operation.SchemaVersion = 2 },
		"operation schema":         func(s *mfaEffectScope) { s.f.Operation.SchemaID = "mfa-enable" },
		"contributor":              func(s *mfaEffectScope) { s.f.Contributor.Owner = "identity/session/postgres" },
		"contributor version":      func(s *mfaEffectScope) { s.f.Contributor.Version = 2 },
		"event":                    func(s *mfaEffectScope) { s.l.EventType = "factor.enabled.v1" },
		"zero before version":      func(s *mfaEffectScope) { s.l.BeforeVersion, s.l.AfterVersion = 0, 1 },
		"final before version":     func(s *mfaEffectScope) { s.l.BeforeVersion, s.l.AfterVersion = math.MaxUint64, 0 },
		"skipped after version":    func(s *mfaEffectScope) { s.l.AfterVersion = 9 },
		"same after version":       func(s *mfaEffectScope) { s.l.AfterVersion = 7 },
	}
	for _, v := range variants {
		for _, base := range v.scopes {
			name := v.name + " " + base.b.SchemaID + " " + base.l.EventType
			t.Run(name, func(t *testing.T) {
				if !v.effect.acceptsScope(base.b, base.f, base.l) {
					t.Fatal("the exact scope was refused")
				}
				for bound, versions := range map[string][2]uint64{"first": {1, 2}, "last": {math.MaxUint64 - 1, math.MaxUint64}} {
					s := base
					s.l.BeforeVersion, s.l.AfterVersion = versions[0], versions[1]
					if !v.effect.acceptsScope(s.b, s.f, s.l) {
						t.Fatal("the", bound, "version step was refused")
					}
				}
				for broken, change := range breaks {
					s := base
					change(&s)
					if v.effect.acceptsScope(s.b, s.f, s.l) {
						t.Fatal("a scope with another", broken, "was accepted")
					}
				}
			})
		}
	}
	var absent *MFARecoverySessionEffect
	s := variants[0].scopes[0]
	if absent.acceptsScope(s.b, s.f, s.l) {
		t.Fatal("a nil effect accepted a scope")
	}
}

// A replacement enrolls a new factor, so its record is that factor's own
// command identity, never the user's; an update or removal's record is the user.
func TestMFASessionEffectScopesBindTheRecordToTheRightOwner(t *testing.T) {
	replacement := mfaEffectScopeFor("identity.mfa.totp-verify", "mfa-totp-enrollment-confirm", "factor.enrolled.v1", "user-a")
	if (&MFARecoverySessionEffect{replacement: true}).acceptsScope(replacement.b, replacement.f, replacement.l) {
		t.Fatal("a replacement accepted the user as its enrollment record")
	}
	replacement.b.UserID, replacement.b.RecordID = "AAAAAAAAAAAAAAAAAAAACA", "AAAAAAAAAAAAAAAAAAAACA"
	if (&MFARecoverySessionEffect{replacement: true}).acceptsScope(replacement.b, replacement.f, replacement.l) {
		t.Fatal("a replacement accepted a record equal to its user")
	}
	for _, event := range []string{"factor.updated.v1", "factor.removed.v1"} {
		s := mfaEffectScopeFor("identity.mfa.factor-update", "mfa-factor-update", event, "user-a")
		s.b.SchemaID = "mfa-security-key-remove"
		s.f.Operation.SchemaID = s.b.SchemaID
		if got := (&MFARecoverySessionEffect{factorManagement: true}).acceptsScope(s.b, s.f, s.l); got != (event == "factor.removed.v1") {
			t.Fatal("security-key removal scope for", event, "was", got)
		}
	}
}

// A retained disposition recovers as committed only when every read-back
// column holds on its own terms and its result digest recomputes.
func TestMFARecoveryDispositionRowRecoversOnlyAConsistentRow(t *testing.T) {
	l := kernel.LifecyclePlan{EventType: "factor.recovery-regenerated.v1", BeforeVersion: 7, AfterVersion: 8}
	digest := func(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }
	row := func(count int64) mfaRecoveryDispositionRow {
		r := mfaRecoveryDispositionRow{sourceID: "session-a", sourceVersion: "3", before: "7", after: "8", source: digest(1), chain: digest(2), binding: digest(3), count: count}
		want := mfaRecoveryEffectResult([32]byte(r.binding), [32]byte(r.source), [32]byte(r.chain), uint32(r.count), l.BeforeVersion, l.AfterVersion)
		r.result = want[:]
		return r
	}
	for _, count := range []int64{1, 1024} {
		if status, err := row(count).recovery(l); status != kernel.RecoveryCommitted || err != nil {
			t.Fatal("a consistent disposition of", count, "sessions did not recover", status, err)
		}
	}
	for name, change := range map[string]func(*mfaRecoveryDispositionRow){
		"empty source session":        func(r *mfaRecoveryDispositionRow) { r.sourceID = "" },
		"invisible source session":    func(r *mfaRecoveryDispositionRow) { r.sourceID = "session a" },
		"no revoked session":          func(r *mfaRecoveryDispositionRow) { r.count = 0 },
		"more than the cap":           func(r *mfaRecoveryDispositionRow) { r.count = 1025 },
		"short source digest":         func(r *mfaRecoveryDispositionRow) { r.source = digest(1)[:31] },
		"short chain digest":          func(r *mfaRecoveryDispositionRow) { r.chain = digest(2)[:31] },
		"short binding digest":        func(r *mfaRecoveryDispositionRow) { r.binding = digest(3)[:31] },
		"short result digest":         func(r *mfaRecoveryDispositionRow) { r.result = r.result[:31] },
		"another before version":      func(r *mfaRecoveryDispositionRow) { r.before = "6" },
		"another after version":       func(r *mfaRecoveryDispositionRow) { r.after = "9" },
		"zero source version":         func(r *mfaRecoveryDispositionRow) { r.sourceVersion = "0" },
		"noncanonical source version": func(r *mfaRecoveryDispositionRow) { r.sourceVersion = "03" },
		"another result":              func(r *mfaRecoveryDispositionRow) { r.result = digest(4) },
	} {
		r := row(2)
		change(&r)
		// Digest lengths are checked before the digest is recomputed, so a
		// short column never reaches the fixed-size conversion.
		if status, err := r.recovery(l); status != kernel.RecoveryUnknown || err != (identity.UnavailableError{}) {
			t.Fatal("a disposition with", name, "recovered as", status, err)
		}
	}
	// The result digest covers the count and both factor versions.
	base := row(2)
	for name, changed := range map[string]kernel.LifecyclePlan{"another before version": {BeforeVersion: 8, AfterVersion: 8}, "another after version": {BeforeVersion: 7, AfterVersion: 9}} {
		r := base
		r.before, r.after = strconv.FormatUint(changed.BeforeVersion, 10), strconv.FormatUint(changed.AfterVersion, 10)
		if status, err := r.recovery(changed); status != kernel.RecoveryUnknown || err != (identity.UnavailableError{}) {
			t.Fatal("a result digest survived", name, status, err)
		}
	}
	recount := base
	recount.count = 3
	if status, err := recount.recovery(l); status != kernel.RecoveryUnknown || err != (identity.UnavailableError{}) {
		t.Fatal("a result digest survived another count", status, err)
	}
}
