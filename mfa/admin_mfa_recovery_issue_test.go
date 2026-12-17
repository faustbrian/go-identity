package mfa_test

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
)

func recoveryIssueIntentSpec() mfa.AdminMFARecoveryIssueIntentSpec {
	return mfa.AdminMFARecoveryIssueIntentSpec{
		TenantID:                    "tenant",
		UserID:                      "target",
		AdministratorID:             "recovery-administrator",
		ApproverID:                  "recovery-approver",
		ResetCommandID:              "AAAAAAAAAAAAAAAAAAAAAQ",
		ResetFactorAuthorityVersion: 8,
		ResetCascadeID:              "AAAAAAAAAAAAAAAAAAAABA",
		ResetCascadeGeneration:      1,
		IdentifierKind:              identity.IdentifierEmail,
		IdentifierID:                "verified-channel",
		IdentifierVersion:           3,
		VerificationVersion:         5,
		Reason:                      "verified separate recovery request",
	}
}

func TestAdminMFARecoveryIssueIntentRejectsIncompleteOrAmbiguousScope(t *testing.T) {
	for name, modify := range map[string]func(*mfa.AdminMFARecoveryIssueIntentSpec){
		"tenant absent":              func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.TenantID = "" },
		"target absent":              func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.UserID = "" },
		"administrator absent":       func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.AdministratorID = "" },
		"approver absent":            func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.ApproverID = "" },
		"self approval":              func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.ApproverID = s.AdministratorID },
		"target approval":            func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.ApproverID = identity.ActorID(s.UserID) },
		"reset absent":               func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.ResetCommandID = "" },
		"reset zero":                 func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.ResetCommandID = "AAAAAAAAAAAAAAAAAAAAAA" },
		"reset noncanonical":         func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.ResetCommandID = "AAAAAAAAAAAAAAAAAAAAAQ==" },
		"factor generation absent":   func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.ResetFactorAuthorityVersion = 0 },
		"factor generation unbumped": func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.ResetFactorAuthorityVersion = 1 },
		"cascade absent":             func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.ResetCascadeID = "" },
		"cascade zero":               func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.ResetCascadeID = "AAAAAAAAAAAAAAAAAAAAAA" },
		"cascade generation absent":  func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.ResetCascadeGeneration = 0 },
		"kind absent":                func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.IdentifierKind = "" },
		"username channel":           func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.IdentifierKind = identity.IdentifierUsername },
		"identifier absent":          func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.IdentifierID = "" },
		"identifier malformed":       func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.IdentifierID = "bad\nidentifier" },
		"identifier version absent":  func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.IdentifierVersion = 0 },
		"verification absent":        func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.VerificationVersion = 0 },
		"reason absent":              func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.Reason = "" },
		"reason blank":               func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.Reason = " \u2003 " },
		"reason control":             func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.Reason = "private\nreason" },
		"reason invalid UTF8":        func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.Reason = string([]byte{0xff}) },
		"reason too long":            func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.Reason = strings.Repeat("x", 1025) },
	} {
		t.Run(name, func(t *testing.T) {
			spec := recoveryIssueIntentSpec()
			modify(&spec)
			intent, err := mfa.NewAdminMFARecoveryIssueIntent(spec)
			var invalid identity.InvalidInputError
			if !errors.As(err, &invalid) || intent != (mfa.AdminMFARecoveryIssueIntent{}) {
				t.Fatal("invalid scope did not return zero intent and typed invalid input")
			}
		})
	}
	if digest, err := (mfa.AdminMFARecoveryIssueIntent{}).Digest(); err == nil || digest != ([32]byte{}) {
		t.Fatal("zero intent produced a usable digest")
	}
}

func TestAdminMFARecoveryIssueIntentFreezesScopeWithoutAssertingCommit(t *testing.T) {
	spec := recoveryIssueIntentSpec()
	original := spec
	intent, err := mfa.NewAdminMFARecoveryIssueIntent(spec)
	if err != nil {
		t.Fatal(err)
	}
	spec.Reason = "changed original"
	snapshot := intent.Spec()
	snapshot.ResetCommandID = "AAAAAAAAAAAAAAAAAAAABQ"
	snapshot.Reason = "changed snapshot"
	if intent.Validate() != nil || intent.Spec() != original {
		t.Fatal("caller mutation changed the retained exact intent")
	}

	// This is a different supported verified-channel profile, not a discovery
	// fallback. Construction is intentionally structural: it performs no reset
	// lookup and makes no assertion about cascade consumer completion.
	phone := original
	phone.IdentifierKind = identity.IdentifierPhone
	phone.IdentifierID = "verified-phone"
	phone.Reason = strings.Repeat("x", 1024)
	if _, err := mfa.NewAdminMFARecoveryIssueIntent(phone); err != nil {
		t.Fatalf("explicit phone channel or maximum bounded reason rejected: %v", err)
	}
}

func TestAdminMFARecoveryIssueDigestHasSeparateCanonicalDomain(t *testing.T) {
	intent, err := mfa.NewAdminMFARecoveryIssueIntent(recoveryIssueIntentSpec())
	if err != nil {
		t.Fatal(err)
	}
	wire := `{"Version":1,"Operation":"identity.admin.mfa-recovery-issue","Tenant":"tenant","TargetUser":"target","Administrator":"recovery-administrator","Approver":"recovery-approver","ResetCommand":"AAAAAAAAAAAAAAAAAAAAAQ","ResetFactorAuthorityVersion":8,"ResetCascade":"AAAAAAAAAAAAAAAAAAAABA","ResetCascadeGeneration":1,"IdentifierKind":"email","Identifier":"verified-channel","IdentifierVersion":3,"VerificationVersion":5,"Reason":"verified separate recovery request"}`
	digest, err := intent.Digest()
	if err != nil || digest != sha256.Sum256([]byte(wire)) {
		t.Fatalf("issuance canonical wire mismatch: %v", err)
	}
	repeated, err := intent.Digest()
	if err != nil || repeated != digest {
		t.Fatal("unchanged intent digest was not deterministic")
	}
	wrongDomain := strings.Replace(wire, "identity.admin.mfa-recovery-issue", "identity.admin.mfa-reset", 1)
	if digest == sha256.Sum256([]byte(wrongDomain)) {
		t.Fatal("issuance digest accepted reset operation domain")
	}
}

func TestAdminMFARecoveryIssueDigestBindsEveryOriginalField(t *testing.T) {
	spec := recoveryIssueIntentSpec()
	intent, err := mfa.NewAdminMFARecoveryIssueIntent(spec)
	if err != nil {
		t.Fatal(err)
	}
	original, err := intent.Digest()
	if err != nil {
		t.Fatal(err)
	}
	for name, modify := range map[string]func(*mfa.AdminMFARecoveryIssueIntentSpec){
		"tenant":             func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.TenantID = "other-tenant" },
		"target":             func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.UserID = "other-target" },
		"administrator":      func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.AdministratorID = "other-administrator" },
		"approver":           func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.ApproverID = "other-approver" },
		"reset command":      func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.ResetCommandID = "AAAAAAAAAAAAAAAAAAAABQ" },
		"factor generation":  func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.ResetFactorAuthorityVersion++ },
		"cascade":            func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.ResetCascadeID = "AAAAAAAAAAAAAAAAAAAABg" },
		"cascade generation": func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.ResetCascadeGeneration++ },
		"identifier kind":    func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.IdentifierKind = identity.IdentifierPhone },
		"identifier":         func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.IdentifierID = "other-verified-channel" },
		"identifier version": func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.IdentifierVersion++ },
		"verification":       func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.VerificationVersion++ },
		"reason":             func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.Reason = "different approved request" },
	} {
		t.Run(name, func(t *testing.T) {
			changed := spec
			modify(&changed)
			next, err := mfa.NewAdminMFARecoveryIssueIntent(changed)
			if err != nil {
				t.Fatal(err)
			}
			digest, err := next.Digest()
			if err != nil || digest == original {
				t.Fatalf("changed field lost binding: %v", err)
			}
		})
	}
}

func TestAdminMFARecoveryIssueApprovalReferenceIsPurposeBoundLocatorOnly(t *testing.T) {
	const record = "AAAAAAAAAAAAAAAAAAAABQ"
	const prefix = "mfa-recovery-issue-approval.v1."
	ref, err := mfa.ParseAdminMFARecoveryIssueApprovalReference(prefix + record)
	if err != nil || ref.Validate() != nil || ref.ID() != identity.CommandID(record) {
		t.Fatalf("exact issuance locator rejected: %v", err)
	}
	resetRef, err := mfa.ParseAdminMFAResetApprovalReference(record)
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{"", record, string(resetRef.ID()), "mfa-reset-approval.v1." + record, "mfa-recovery-issue-approval.v2." + record, prefix, prefix + "AAAAAAAAAAAAAAAAAAAAAA", prefix + record + "=", " " + prefix + record, prefix + record + "\n"} {
		if ref, err := mfa.ParseAdminMFARecoveryIssueApprovalReference(raw); err == nil || ref != (mfa.AdminMFARecoveryIssueApprovalReference{}) {
			t.Fatal("absent, malformed or wrong-purpose locator accepted")
		}
	}
	if (mfa.AdminMFARecoveryIssueApprovalReference{}).Validate() == nil {
		t.Fatal("zero issuance reference accepted")
	}
	if reflect.TypeOf(resetRef).ConvertibleTo(reflect.TypeOf(ref)) {
		t.Fatal("reset approval reference is directly convertible to issuance reference")
	}
	// The public parser intentionally performs no lookup. Even a well-formed
	// tagged locator is not approval; native purpose/intent/custody checks remain
	// mandatory. No fake captured approval or commit fixture is introduced here.
}

func TestAdminMFARecoveryIssueExplicitDigestDoesNotEnableImplicitExport(t *testing.T) {
	intent, err := mfa.NewAdminMFARecoveryIssueIntent(recoveryIssueIntentSpec())
	if err != nil {
		t.Fatal(err)
	}
	ref, err := mfa.ParseAdminMFARecoveryIssueApprovalReference("mfa-recovery-issue-approval.v1.AAAAAAAAAAAAAAAAAAAABQ")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := intent.Digest(); err != nil {
		t.Fatal(err)
	}
	for _, value := range []interface {
		MarshalText() ([]byte, error)
		LogValue() slog.Value
	}{intent, intent.Spec(), ref} {
		if data, err := json.Marshal(value); !errors.Is(err, identity.ForbiddenError{}) || len(data) != 0 {
			t.Fatal("implicit JSON export was not forbidden")
		}
		if data, err := value.MarshalText(); !errors.Is(err, identity.ForbiddenError{}) || len(data) != 0 {
			t.Fatal("implicit text export was not forbidden")
		}
		formatted := fmt.Sprintf("%v %+v %#v", value, value, value) + value.LogValue().String()
		for _, sensitive := range []string{"verified separate recovery request", "recovery-administrator", "verified-channel", "AAAAAAAAAAAAAAAAAAAABQ"} {
			if strings.Contains(formatted, sensitive) {
				t.Fatal("sensitive binding leaked through diagnostics")
			}
		}
	}
}
