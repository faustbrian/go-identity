package mfa_test

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
)

func canonicalResetDigestSpec() mfa.AdminMFAResetIntentSpec {
	return mfa.AdminMFAResetIntentSpec{TenantID: "tenant", UserID: "target", AdministratorID: "administrator", ApproverID: "approver", Target: mfa.OneFactor, FactorID: "AAAAAAAAAAAAAAAAAAAABA", ExpectedAuthorityVersion: 7, Reason: "verified recovery request"}
}

func TestAdminMFAResetIntentDigestPreservesOriginalVersionOneWire(t *testing.T) {
	for _, test := range []struct {
		name   string
		modify func(*mfa.AdminMFAResetIntentSpec)
		wire   string
	}{
		{"one factor", func(*mfa.AdminMFAResetIntentSpec) {}, `{"Version":1,"Operation":"identity.admin.mfa-reset","Tenant":"tenant","TargetUser":"target","Administrator":"administrator","Approver":"approver","Target":1,"Factor":"AAAAAAAAAAAAAAAAAAAABA","AuthorityVersion":7,"Reason":"verified recovery request"}`},
		{"all factors", func(s *mfa.AdminMFAResetIntentSpec) { s.Target = mfa.AllFactors; s.FactorID = "" }, `{"Version":1,"Operation":"identity.admin.mfa-reset","Tenant":"tenant","TargetUser":"target","Administrator":"administrator","Approver":"approver","Target":2,"Factor":"","AuthorityVersion":7,"Reason":"verified recovery request"}`},
		{"default HTML escaping", func(s *mfa.AdminMFAResetIntentSpec) { s.Reason = `approved <admin>&"name"` }, `{"Version":1,"Operation":"identity.admin.mfa-reset","Tenant":"tenant","TargetUser":"target","Administrator":"administrator","Approver":"approver","Target":1,"Factor":"AAAAAAAAAAAAAAAAAAAABA","AuthorityVersion":7,"Reason":"approved \u003cadmin\u003e\u0026\"name\""}`},
		{"full width version", func(s *mfa.AdminMFAResetIntentSpec) { s.ExpectedAuthorityVersion = math.MaxUint64 - 1 }, `{"Version":1,"Operation":"identity.admin.mfa-reset","Tenant":"tenant","TargetUser":"target","Administrator":"administrator","Approver":"approver","Target":1,"Factor":"AAAAAAAAAAAAAAAAAAAABA","AuthorityVersion":18446744073709551614,"Reason":"verified recovery request"}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			spec := canonicalResetDigestSpec()
			test.modify(&spec)
			intent, err := mfa.NewAdminMFAResetIntent(spec)
			if err != nil {
				t.Fatal(err)
			}
			digest, err := intent.Digest()
			if err != nil || digest != sha256.Sum256([]byte(test.wire)) {
				t.Fatalf("intent digest changed original canonical wire: %v", err)
			}
			if digest != originalResetApprovalDigest(t, spec) {
				t.Fatal("new owner differs from previous native approval codec")
			}
		})
	}
}

// Independent copy of the exact old native approval encoding is retained only
// in this compatibility test. Production has one codec owner in mfa.
func originalResetApprovalDigest(t *testing.T, s mfa.AdminMFAResetIntentSpec) [32]byte {
	t.Helper()
	wire, err := json.Marshal(struct {
		Version                                                uint8
		Operation, Tenant, TargetUser, Administrator, Approver string
		Target                                                 uint8
		Factor                                                 string
		AuthorityVersion                                       uint64
		Reason                                                 string
	}{1, "identity.admin.mfa-reset", string(s.TenantID), string(s.UserID), string(s.AdministratorID), string(s.ApproverID), uint8(s.Target), string(s.FactorID), s.ExpectedAuthorityVersion, s.Reason})
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wire)
	return sha256.Sum256(wire)
}

func TestAdminMFAResetIntentDigestBindsEveryOriginalField(t *testing.T) {
	spec := canonicalResetDigestSpec()
	intent, err := mfa.NewAdminMFAResetIntent(spec)
	if err != nil {
		t.Fatal(err)
	}
	before, err := intent.Digest()
	if err != nil {
		t.Fatal(err)
	}
	for name, modify := range map[string]func(*mfa.AdminMFAResetIntentSpec){
		"tenant":        func(s *mfa.AdminMFAResetIntentSpec) { s.TenantID = "other-tenant" },
		"target user":   func(s *mfa.AdminMFAResetIntentSpec) { s.UserID = "other-target" },
		"administrator": func(s *mfa.AdminMFAResetIntentSpec) { s.AdministratorID = "other-administrator" },
		"approver":      func(s *mfa.AdminMFAResetIntentSpec) { s.ApproverID = "other-approver" },
		"scope":         func(s *mfa.AdminMFAResetIntentSpec) { s.Target = mfa.AllFactors; s.FactorID = "" },
		"factor":        func(s *mfa.AdminMFAResetIntentSpec) { s.FactorID = "AAAAAAAAAAAAAAAAAAAABg" },
		"authority":     func(s *mfa.AdminMFAResetIntentSpec) { s.ExpectedAuthorityVersion++ },
		"reason":        func(s *mfa.AdminMFAResetIntentSpec) { s.Reason = "other reason" },
	} {
		t.Run(name, func(t *testing.T) {
			changed := spec
			modify(&changed)
			next, err := mfa.NewAdminMFAResetIntent(changed)
			if err != nil {
				t.Fatal(err)
			}
			digest, err := next.Digest()
			if err != nil || digest == before || digest != originalResetApprovalDigest(t, changed) {
				t.Fatalf("changed field lost canonical binding: %v", err)
			}
		})
	}
}

func TestAdminMFAResetIntentDigestDoesNotEnableImplicitExport(t *testing.T) {
	var invalid identity.InvalidInputError
	if digest, err := (mfa.AdminMFAResetIntent{}).Digest(); !errors.As(err, &invalid) || digest != ([32]byte{}) {
		t.Fatal("zero intent did not return zero digest and typed invalid input")
	}
	intent, err := mfa.NewAdminMFAResetIntent(canonicalResetDigestSpec())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := intent.Digest(); err != nil {
		t.Fatal(err)
	}
	for _, value := range []any{intent, intent.Spec()} {
		if data, err := json.Marshal(value); err == nil || len(data) != 0 {
			t.Fatal("explicit digest enabled implicit JSON export")
		}
		if strings.Contains(fmt.Sprintf("%v %+v %#v", value, value, value), "verified recovery request") {
			t.Fatal("reason leaked through formatting")
		}
	}
	if strings.Contains(intent.LogValue().String(), "verified recovery request") || strings.Contains(intent.Spec().LogValue().String(), "verified recovery request") {
		t.Fatal("reason leaked through logging")
	}
}
