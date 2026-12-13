package mfapostgres

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"fmt"
	"strings"
	"testing"

	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestUserAnonymizeTOTPVerificationRejectsUnboundAdmission(t *testing.T) {
	service := &TOTPActiveStepUpService{state: func() *activeStepUpState { return &activeStepUpState{} }}
	for _, page := range []UserAnonymizeTOTPVerificationPage{{}, {Limit: 65}, {Limit: 1, AfterProofID: "invalid"}, {Limit: 1}} {
		for _, ctx := range []context.Context{nil, context.Background()} {
			got, err := service.EraseUserAnonymizeTOTPVerificationPage(ctx, nil, kernel.UserAnonymizeCascadeScope{}, kernel.UserAnonymizeConsumerSelection{ID: "identity/mfa"}, page)
			if err == nil || got != (UserAnonymizeTOTPVerificationPageResult{}) {
				t.Fatal("missing exact native admission permitted signed-material erasure", err)
			}
		}
	}
	for _, service := range []*TOTPActiveStepUpService{nil, {}} {
		if got, err := service.EraseUserAnonymizeTOTPVerificationPage(context.Background(), nil, kernel.UserAnonymizeCascadeScope{}, kernel.UserAnonymizeConsumerSelection{ID: "identity/mfa"}, UserAnonymizeTOTPVerificationPage{Limit: 1}); err == nil || got != (UserAnonymizeTOTPVerificationPageResult{}) {
			t.Fatal("missing original verification-key owner permitted erasure", err)
		}
	}
	if got, err := service.EraseUserAnonymizeTOTPVerificationPage(context.Background(), nil, kernel.UserAnonymizeCascadeScope{}, kernel.UserAnonymizeConsumerSelection{ID: "identity/session"}, UserAnonymizeTOTPVerificationPage{Limit: 1}); err == nil || got != (UserAnonymizeTOTPVerificationPageResult{}) {
		t.Fatal("another frozen consumer could select TOTP verification erasure", err)
	}
}

func TestRetainedTOTPVerificationRejectsContradictoryOriginals(t *testing.T) {
	r := factorVerificationFixture(t)
	wire, err := encodeFactorVerificationRecord(r)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wire)
	for _, mode := range []string{"original", "disposed", "foreign subject", "foreign tenant", "foreign proof", "foreign factor", "changed enrollment", "changed authority", "noncanonical version", "missing signature key", "wrong signature key", "corrupt present", "missing present", "disposed with bytes"} {
		t.Run(mode, func(t *testing.T) {
			id, tenant, user, factor := string(r.Original.Proof.Proof.ID), "tenant-a", "user-a", r.Original.CredentialID
			enrollment, authority, disposed, payload := "2", "3", false, wire
			keys := userAnonymizeTOTPVerificationKeys()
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
			err := validateRetainedTOTPVerification(id, tenant, user, factor, enrollment, authority, disposed, payload, keys)
			if (err == nil) != (mode == "original" || mode == "disposed") {
				t.Fatal("retained proof validation lost the signed original or terminal-absence distinction", err)
			}
		})
	}
}

func userAnonymizeTOTPVerificationKeys() map[string]ed25519.PublicKey {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{42}, ed25519.SeedSize))
	defer clear(key)
	return map[string]ed25519.PublicKey{"evidence-v1": key.Public().(ed25519.PublicKey)}
}

func TestUserAnonymizeTOTPVerificationDiagnosticsRedactCursorAndState(t *testing.T) {
	for _, value := range []any{
		UserAnonymizeTOTPVerificationPage{AfterProofID: "AAAAAAAAAAAAAAAAAAAAAQ", Limit: 17},
		UserAnonymizeTOTPVerificationPageResult{NextProofID: "AAAAAAAAAAAAAAAAAAAAAQ", Erased: 17, Examined: 17, More: true},
	} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
			got := fmt.Sprintf(verb, value)
			if !strings.Contains(got, "(redacted)") || strings.Contains(got, "AAAAAAAAAAAAAAAAAAAAAQ") || strings.Contains(got, "17") {
				t.Fatal("verification-disposal diagnostics exposed retained proof identity or state", got)
			}
		}
	}
}

func TestUserAnonymizeTOTPVerificationMigrationPreservesNativeHistory(t *testing.T) {
	base := FactorManagementMigrationSource{Base: FactorVerificationMigrationSource{Base: RecoveryMigrationSource{Base: TOTPFactorMigrationSource{Base: ContinuationMigrationSource{Base: MigrationSource{Version: 1}, Version: 2}, Version: 3}, Version: 4}, Version: 5}, Version: 6}
	before, err := base.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	after, err := (UserAnonymizeTOTPVerificationErasureMigrationSource{Base: base, Version: 7}).Load(t.Context())
	if err != nil || len(after) != len(before)+1 {
		t.Fatal("optional verification erasure did not append native history", err)
	}
	for i, old := range before {
		if old != after[i] {
			t.Fatal("published native verification history changed")
		}
	}
	for _, source := range []UserAnonymizeTOTPVerificationErasureMigrationSource{{}, {Base: base}, {Base: base, Version: 6}} {
		if _, err := source.Load(t.Context()); err == nil {
			t.Fatal("missing or overlapping erasure history accepted")
		}
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := (UserAnonymizeTOTPVerificationErasureMigrationSource{Base: base, Version: 7}).Load(canceled); err == nil {
		t.Fatal("canceled optional verification history accepted")
	}
}
