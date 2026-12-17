package mfa_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/session"
)

func resetIntentSpec() mfa.AdminMFAResetIntentSpec {
	return mfa.AdminMFAResetIntentSpec{TenantID: "tenant", UserID: "target", AdministratorID: "administrator", ApproverID: "approver", Target: mfa.OneFactor, FactorID: "AAAAAAAAAAAAAAAAAAAABA", ExpectedAuthorityVersion: 7, Reason: "verified recovery request"}
}

func TestAdminMFAResetIntentRequiresExactScopeDistinctActorsAndVersion(t *testing.T) {
	for _, target := range []mfa.FactorTarget{mfa.OneFactor, mfa.AllFactors} {
		spec := resetIntentSpec()
		spec.Target = target
		if target == mfa.AllFactors {
			spec.FactorID = ""
		}
		intent, err := mfa.NewAdminMFAResetIntent(spec)
		if err != nil || intent.Validate() != nil || intent.Spec() != spec {
			t.Fatalf("valid exact intent rejected: %v", err)
		}
	}
	for name, mutate := range map[string]func(*mfa.AdminMFAResetIntentSpec){
		"tenant":             func(s *mfa.AdminMFAResetIntentSpec) { s.TenantID = "" },
		"target user":        func(s *mfa.AdminMFAResetIntentSpec) { s.UserID = "" },
		"administrator":      func(s *mfa.AdminMFAResetIntentSpec) { s.AdministratorID = "" },
		"approver":           func(s *mfa.AdminMFAResetIntentSpec) { s.ApproverID = "" },
		"self approval":      func(s *mfa.AdminMFAResetIntentSpec) { s.ApproverID = s.AdministratorID },
		"target approval":    func(s *mfa.AdminMFAResetIntentSpec) { s.ApproverID = identity.ActorID(s.UserID) },
		"unspecified target": func(s *mfa.AdminMFAResetIntentSpec) { s.Target = 0 },
		"unknown target":     func(s *mfa.AdminMFAResetIntentSpec) { s.Target = 255 },
		"missing factor":     func(s *mfa.AdminMFAResetIntentSpec) { s.FactorID = "" },
		"malformed factor":   func(s *mfa.AdminMFAResetIntentSpec) { s.FactorID = "factor" },
		"all with factor":    func(s *mfa.AdminMFAResetIntentSpec) { s.Target = mfa.AllFactors },
		"zero version":       func(s *mfa.AdminMFAResetIntentSpec) { s.ExpectedAuthorityVersion = 0 },
		"exhausted version":  func(s *mfa.AdminMFAResetIntentSpec) { s.ExpectedAuthorityVersion = math.MaxUint64 },
		"missing reason":     func(s *mfa.AdminMFAResetIntentSpec) { s.Reason = "" },
		"oversized reason":   func(s *mfa.AdminMFAResetIntentSpec) { s.Reason = strings.Repeat("r", 1025) },
		"control reason":     func(s *mfa.AdminMFAResetIntentSpec) { s.Reason = "reason\n" },
	} {
		t.Run(name, func(t *testing.T) {
			spec := resetIntentSpec()
			mutate(&spec)
			intent, err := mfa.NewAdminMFAResetIntent(spec)
			if err == nil || intent.Validate() == nil || intent.Spec() != (mfa.AdminMFAResetIntentSpec{}) {
				t.Fatal("invalid intent retained")
			}
		})
	}
}

func TestAdminMFAResetIntentSnapshotCannotChangeOriginalActorsOrTarget(t *testing.T) {
	spec := resetIntentSpec()
	intent, err := mfa.NewAdminMFAResetIntent(spec)
	if err != nil {
		t.Fatal(err)
	}
	snapshot := intent.Spec()
	snapshot.ApproverID = snapshot.AdministratorID
	snapshot.UserID = "other"
	if intent.Spec() != spec {
		t.Fatal("mutable snapshot changed retained intent")
	}
}

func TestAdminMFAResetAdmissionRejectsFabricatedAuthentication(t *testing.T) {
	intent, err := mfa.NewAdminMFAResetIntent(resetIntentSpec())
	if err != nil {
		t.Fatal(err)
	}
	key, err := identity.NewIdempotencyKey([]byte("admin-mfa-reset-fixture"))
	if err != nil {
		t.Fatal(err)
	}
	ref, err := mfa.ParseAdminMFAResetApprovalReference("AAAAAAAAAAAAAAAAAAAABQ")
	if err != nil {
		t.Fatal(err)
	}
	r := mfa.AdminMFAResetRequest{Intent: intent, IdempotencyKey: key, Approval: ref}
	if err := r.ValidateAt(time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)); !errors.Is(err, identity.ForbiddenError{}) {
		t.Fatalf("unowned session observations did not deny authentication: %v", err)
	}
	capture := mfa.AdminMFAResetApprovalCaptureRequest{Intent: intent}
	if err := capture.ValidateAt(time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)); !errors.Is(err, identity.ForbiddenError{}) {
		t.Fatalf("unowned approver session did not deny capture: %v", err)
	}
}

func TestAdminMFAResetApprovalReferenceRequiresCanonicalNativeLocator(t *testing.T) {
	if (mfa.AdminMFAResetApprovalReference{}).Validate() == nil {
		t.Fatal("zero reference accepted")
	}
	for _, raw := range []string{"", "approval", "AAAAAAAAAAAAAAAAAAAAAA", "AAAAAAAAAAAAAAAAAAAABQ=", strings.Repeat("r", 4096)} {
		ref, err := mfa.ParseAdminMFAResetApprovalReference(raw)
		if err == nil || ref.ID() != "" || ref.Validate() == nil {
			t.Fatal("malformed reference retained")
		}
	}
	raw := "AAAAAAAAAAAAAAAAAAAABQ"
	ref, err := mfa.ParseAdminMFAResetApprovalReference(raw)
	if err != nil || ref.Validate() != nil || string(ref.ID()) != raw {
		t.Fatal("canonical locator rejected")
	}
	// This verifies only syntax. The earlier authentication test supplies this
	// same parseable locator and still denies; no native approval was issued.
}

func TestAdminMFAResetExecutionRejectsMissingApprovalReference(t *testing.T) {
	intent, err := mfa.NewAdminMFAResetIntent(resetIntentSpec())
	if err != nil {
		t.Fatal(err)
	}
	key, err := identity.NewIdempotencyKey([]byte("admin-mfa-reset-fixture"))
	if err != nil {
		t.Fatal(err)
	}
	r := mfa.AdminMFAResetRequest{Intent: intent, IdempotencyKey: key}
	var invalid identity.InvalidInputError
	if err := r.ValidateAt(time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)); !errors.As(err, &invalid) {
		t.Fatalf("missing reference was not rejected structurally: %v", err)
	}
}

func TestAdminMFAResetExecutionAndCaptureKeepCredentialCustodySeparate(t *testing.T) {
	// The public request shape itself is the tested contract: each boundary
	// borrows only its own actor observation and synchronizer, never both.
	for _, value := range []any{mfa.AdminMFAResetRequest{}, mfa.AdminMFAResetApprovalCaptureRequest{}} {
		typeOf := reflect.TypeOf(value)
		observations, synchronizers := 0, 0
		for i := 0; i < typeOf.NumField(); i++ {
			switch typeOf.Field(i).Type {
			case reflect.TypeOf(session.GetResult{}):
				observations++
			case reflect.TypeOf(session.CSRFToken{}):
				synchronizers++
			}
		}
		if observations != 1 || synchronizers != 1 {
			t.Fatalf("%s borrows credentials for multiple actors", typeOf.Name())
		}
	}
	resetType := reflect.TypeOf(mfa.AdminMFAResetRequest{})
	for _, field := range []string{"Approver", "ApprovalCSRFToken", "ApprovalCaller"} {
		if _, present := resetType.FieldByName(field); present {
			t.Fatalf("reset execution borrows approver credential field %s", field)
		}
	}
}

func TestAdminMFAResetResultCannotImplyResetFromUnknownOutcome(t *testing.T) {
	command := identity.CommandID("AAAAAAAAAAAAAAAAAAAABA")
	for _, outcome := range []identity.CommitOutcome{identity.CommitOutcomeNotCommitted, identity.CommitOutcomeUnknown, identity.CommitOutcomeConflict, identity.CommitOutcomeInProgress} {
		r := mfa.AdminMFAResetResult{CommandID: command, Outcome: outcome}
		if r.Validate() != nil {
			t.Fatal("valid metadata outcome rejected")
		}
		r.AuthorityVersion = 8
		if r.Validate() == nil {
			t.Fatal("uncommitted outcome claimed reset generation")
		}
	}
	for _, outcome := range []identity.CommitOutcome{identity.CommitOutcomeInvalid, identity.CommitOutcome(255)} {
		if (mfa.AdminMFAResetResult{CommandID: command, Outcome: outcome}).Validate() == nil {
			t.Fatal("invalid outcome accepted")
		}
	}
	r := mfa.AdminMFAResetResult{CommandID: command, Outcome: identity.CommitOutcomeCommitted, AuthorityVersion: 8}
	if r.Validate() != nil {
		t.Fatal("committed generation rejected")
	}
	r.AuthorityVersion = 0
	if r.Validate() == nil {
		t.Fatal("commit without generation accepted")
	}
}

func TestAdminMFAResetIntentAndRequestRefuseImplicitExport(t *testing.T) {
	intent, err := mfa.NewAdminMFAResetIntent(resetIntentSpec())
	if err != nil {
		t.Fatal(err)
	}
	ref, err := mfa.ParseAdminMFAResetApprovalReference("AAAAAAAAAAAAAAAAAAAABQ")
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []any{intent, intent.Spec(), mfa.AdminMFAResetRequest{Intent: intent, Approval: ref}, mfa.AdminMFAResetApprovalCaptureRequest{Intent: intent}, ref} {
		if data, err := json.Marshal(value); err == nil || len(data) != 0 {
			t.Fatal("implicit export accepted")
		}
		if strings.Contains(fmt.Sprintf("%+v %#v", value, value), "verified recovery request") {
			t.Fatal("reason leaked")
		}
	}
}
