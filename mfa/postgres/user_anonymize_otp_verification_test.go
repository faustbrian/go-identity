package mfapostgres

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestUserAnonymizeOTPVerificationRejectsUnboundAdmission(t *testing.T) {
	service := &OTPActiveStepUpService{state: &otpActiveState{}}
	for _, page := range []UserAnonymizeOTPVerificationPage{{}, {Limit: 65}, {Limit: 1, AfterProofID: "invalid"}, {Limit: 1}} {
		for _, ctx := range []context.Context{nil, context.Background()} {
			got, err := service.EraseUserAnonymizeOTPVerificationPage(ctx, nil, kernel.UserAnonymizeCascadeScope{}, kernel.UserAnonymizeConsumerSelection{ID: "identity/mfa"}, page)
			if err == nil || got != (UserAnonymizeOTPVerificationPageResult{}) {
				t.Fatal("missing exact native admission permitted signed-material erasure", err)
			}
		}
	}
	for _, service := range []*OTPActiveStepUpService{nil, {}} {
		if got, err := service.EraseUserAnonymizeOTPVerificationPage(context.Background(), nil, kernel.UserAnonymizeCascadeScope{}, kernel.UserAnonymizeConsumerSelection{ID: "identity/mfa"}, UserAnonymizeOTPVerificationPage{Limit: 1}); err == nil || got != (UserAnonymizeOTPVerificationPageResult{}) {
			t.Fatal("missing original verification-key owner permitted erasure", err)
		}
	}
	if got, err := service.EraseUserAnonymizeOTPVerificationPage(context.Background(), nil, kernel.UserAnonymizeCascadeScope{}, kernel.UserAnonymizeConsumerSelection{ID: "identity/session"}, UserAnonymizeOTPVerificationPage{Limit: 1}); err == nil || got != (UserAnonymizeOTPVerificationPageResult{}) {
		t.Fatal("another frozen consumer could select OTP verification erasure", err)
	}
}

func TestRetainedOTPVerificationRejectsContradictoryOriginals(t *testing.T) {
	r := otpFactorVerificationFixture(t)
	wire, err := encodeOTPFactorVerificationRecord(r)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wire)
	for _, mode := range []string{"original", "disposed", "foreign subject", "foreign tenant", "foreign proof", "foreign factor", "changed enrollment", "changed authority", "noncanonical version", "missing signature key", "wrong signature key", "corrupt present", "missing present", "disposed with bytes"} {
		t.Run(mode, func(t *testing.T) {
			id, tenant, user, factor := string(r.Original.Proof.Proof.ID), "tenant-a", "user-a", r.Original.CredentialID
			enrollment, authority, disposed, payload := "2", "3", false, wire
			keys := userAnonymizeOTPVerificationKeys()
			switch mode {
			case "disposed":
				disposed, payload = true, nil
			case "foreign subject":
				user = "user-b"
			case "foreign tenant":
				tenant = "tenant-b"
			case "foreign proof":
				id = "AAAAAAAAAAAAAAAAAAAAAw"
			case "foreign factor":
				factor = "AAAAAAAAAAAAAAAAAAAAAw"
			case "changed enrollment":
				enrollment = "3"
			case "changed authority":
				authority = "4"
			case "noncanonical version":
				authority = "03"
			case "missing signature key":
				keys = nil
			case "wrong signature key":
				keys = map[string]ed25519.PublicKey{"evidence-v1": make(ed25519.PublicKey, ed25519.PublicKeySize)}
			case "corrupt present":
				payload = []byte{1}
			case "missing present":
				payload = nil
			case "disposed with bytes":
				disposed = true
			}
			err := validateRetainedOTPVerification(id, tenant, user, factor, enrollment, authority, disposed, payload, keys)
			if (err == nil) != (mode == "original" || mode == "disposed") {
				t.Fatal("retained proof validation lost the signed original or terminal-absence distinction", err)
			}
		})
	}
}

func userAnonymizeOTPVerificationKeys() map[string]ed25519.PublicKey {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{42}, ed25519.SeedSize))
	defer clear(key)
	return map[string]ed25519.PublicKey{"evidence-v1": key.Public().(ed25519.PublicKey)}
}

func TestRetainedOTPVerificationPreservesOnlyOriginalOTPActionProfiles(t *testing.T) {
	for _, mode := range []string{"factor-update", "historical disable", "TOTP method", "TOTP schema", "other action", "changed signature"} {
		t.Run(mode, func(t *testing.T) {
			r := otpFactorVerificationFixture(t)
			switch mode {
			case "historical disable":
				r.Original.Proof.Proof.Purpose = "identity.mfa.disable"
				r.Original.Proof.Action = "identity.mfa.disable"
			case "TOTP method":
				r.Original.Proof.Proof.Method = "totp"
			case "TOTP schema":
				r.Schema = 1
			case "other action":
				r.Original.Proof.Proof.Purpose = "identity.mfa.recovery-regenerate"
				r.Original.Proof.Action = "identity.mfa.recovery-regenerate"
			}
			frame, err := r.Original.SigningBytes()
			if err != nil {
				t.Fatal(err)
			}
			key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{42}, ed25519.SeedSize))
			r.Original.Signature = ed25519.Sign(key, frame)
			clear(frame)
			clear(key)
			if mode == "changed signature" {
				r.Original.Signature[0] ^= 1
			}
			wire, err := json.Marshal(r)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(wire)
			err = validateRetainedOTPVerification(string(r.Original.Proof.Proof.ID), "tenant-a", "user-a", r.Original.CredentialID, "2", "3", false, wire, userAnonymizeOTPVerificationKeys())
			accepted := mode == "factor-update" || mode == "historical disable"
			if (err == nil) != accepted {
				t.Fatal("retained OTP validation changed its native method/action contract", err)
			}
		})
	}
}

func TestUserAnonymizeOTPVerificationDiagnosticsRedactCursorAndState(t *testing.T) {
	for _, value := range []any{
		UserAnonymizeOTPVerificationPage{AfterProofID: "AAAAAAAAAAAAAAAAAAAAAQ", Limit: 17},
		UserAnonymizeOTPVerificationPageResult{NextProofID: "AAAAAAAAAAAAAAAAAAAAAQ", Erased: 17, Examined: 17, More: true},
	} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
			got := fmt.Sprintf(verb, value)
			if !strings.Contains(got, "(redacted)") || strings.Contains(got, "AAAAAAAAAAAAAAAAAAAAAQ") || strings.Contains(got, "17") {
				t.Fatal("verification-disposal diagnostics exposed retained proof identity or state", got)
			}
		}
	}
}

func TestUserAnonymizeOTPVerificationMigrationPreservesNativeHistory(t *testing.T) {
	base := OTPFactorVerificationMigrationSource{Base: MigrationSource{Version: 1}, Version: 2}
	before, err := base.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	after, err := (UserAnonymizeOTPVerificationErasureMigrationSource{Base: base, Version: 3}).Load(t.Context())
	if err != nil || len(after) != len(before)+1 {
		t.Fatal("optional verification erasure did not append native history", err)
	}
	for i, old := range before {
		if old != after[i] {
			t.Fatal("published native verification history changed")
		}
	}
	for _, source := range []UserAnonymizeOTPVerificationErasureMigrationSource{{}, {Base: base}, {Base: base, Version: 2}} {
		if _, err := source.Load(t.Context()); err == nil {
			t.Fatal("missing or overlapping erasure history accepted")
		}
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := (UserAnonymizeOTPVerificationErasureMigrationSource{Base: base, Version: 3}).Load(canceled); err == nil {
		t.Fatal("canceled optional verification history accepted")
	}
}
