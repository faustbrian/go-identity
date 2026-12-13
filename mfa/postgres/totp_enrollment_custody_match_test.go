package mfapostgres

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

func TestStageAbortedEnrollmentOutputErasureRequiresNativeTOTP(t *testing.T) {
	otp := &TOTPEnrollmentService{state: func() *totpEnrollmentState { return &totpEnrollmentState{method: "otp"} }}
	for _, owner := range []*TOTPEnrollmentService{nil, {}, otp} {
		status, err := owner.StageAbortedEnrollmentOutputErasure(t.Context(), nil, kernel.UserAnonymizeCascadeScope{}, "", kernel.UserAnonymizeTOTPEnrollmentOutputSelection{})
		if status != 0 || !errors.As(err, new(identity.InvalidInputError)) {
			t.Fatal("an absent or non-TOTP owner acquired erasure authority", status, err)
		}
	}
}

func TestStageAbortedEnrollmentOutputErasureRequiresCallerDeadline(t *testing.T) {
	owner := &TOTPEnrollmentService{state: func() *totpEnrollmentState {
		return &totpEnrollmentState{method: "totp", crypto: &envelope.Service{}, config: TOTPEnrollmentConfig{MaximumDuration: time.Second}}
	}}
	status, err := owner.StageAbortedEnrollmentOutputErasure(context.Background(), nil, kernel.UserAnonymizeCascadeScope{}, "", kernel.UserAnonymizeTOTPEnrollmentOutputSelection{})
	if status != 0 || !errors.As(err, new(identity.InvalidInputError)) {
		t.Fatal("an unbounded caller reached native coordinator construction", status, err)
	}
}

func TestMatchTOTPEnrollmentCustody(t *testing.T) {
	key := [32]byte{53}
	keys, err := keyring.New(map[string][]byte{"wrap-v1": key[:]})
	if err != nil {
		t.Fatal(err)
	}
	crypto, err := envelope.NewService(keys)
	if err != nil {
		t.Fatal(err)
	}
	policy := kernel.CommandQueryPolicy{PolicyVersion: 5}
	profile := mfa.TOTPProfile{Algorithm: "SHA1", Digits: 6, Period: 30 * time.Second, Issuer: "Example"}
	p := &totpEnrollmentPhase{state: &totpEnrollmentState{method: "totp", crypto: crypto, identity: [32]byte{12}, config: TOTPEnrollmentConfig{
		RequestKeys: kernel.RequestKeyConfig{Namespace: "enrollment-test", Policy: policy}, ActiveEnvelopeKeyID: "wrap-v1",
		PolicyID: "enrollment", Coordinator: kernel.CoordinatorConfig{AdmissionPolicy: &policy}, Profile: profile,
		TTL: 5 * time.Minute, MaximumDuration: time.Second,
	}}}
	op := enrollmentOperation()
	binding := identity.CommandBinding{
		CommandID: "AAAAAAAAAAAAAAAAAAAAAQ", TenantID: "tenant-a", UserID: "user-a", ActorID: "user-a", ActorKind: authorization.SubjectUser,
		OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: "enrollment", PolicyVersion: 5,
		RecordID: "AAAAAAAAAAAAAAAAAAAAAg", CorrelationID: "AAAAAAAAAAAAAAAAAAAAAQ",
	}
	retained := kernel.RequestKeyPreparationBinding{
		Namespace: "enrollment-test", Scope: kernel.RequestKeyScope{TenantID: binding.TenantID, ActorID: binding.ActorID, ActorKind: binding.ActorKind, Method: "POST", RouteID: op.OperationID},
		Admission: kernel.RequestKeyAdmission{CommandID: binding.CommandID, FingerprintKeyVersion: 1},
		Feature:   kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: op}, PolicyVersion: 5, IntentDigest: [32]byte{16},
	}
	created := time.Date(2024, time.January, 2, 0, 0, 0, 0, time.UTC)
	input := totpEnrollmentInput{Schema: 1, Binding: binding, Primary: []byte("opaque fixture snapshot"), Meta: PendingTOTPMetadata{
		TenantID: binding.TenantID, UserID: binding.UserID, FactorID: binding.RecordID, AuthorityVersion: 1,
		Profile: profile, CreatedAt: created, ExpiresAt: created.Add(p.state.config.TTL),
	}}
	assertTOTPEnrollmentCustody(t, p, retained, binding, input)
}

func assertTOTPEnrollmentCustody(t *testing.T, p *totpEnrollmentPhase, retained kernel.RequestKeyPreparationBinding, binding identity.CommandBinding, input totpEnrollmentInput) {
	t.Helper()
	seal := func(input totpEnrollmentInput) []byte {
		t.Helper()
		plain, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		defer clear(plain)
		aad, err := p.inputAAD(retained)
		if err != nil {
			t.Fatal(err)
		}
		wire, err := p.seal(t.Context(), aad, plain)
		if err != nil {
			t.Fatal(err)
		}
		return wire
	}
	// Historical custody remains attributable even when its execution expired.
	wire := seal(input)
	if matched, err := p.MatchTOTPEnrollmentCustody(t.Context(), retained, wire, binding); err != nil || !matched {
		t.Fatal("original historical TOTP input did not match without a session bearer", err)
	}
	for name, changed := range map[string]func(*totpEnrollmentInput){
		"OTP schema":                func(i *totpEnrollmentInput) { i.Schema, i.OTP = 2, &PendingOTPMetadata{} },
		"different factor metadata": func(i *totpEnrollmentInput) { i.Meta.FactorID = "other" },
		"different bound subject":   func(i *totpEnrollmentInput) { i.Binding.UserID = "other" },
		"missing primary snapshot":  func(i *totpEnrollmentInput) { i.Primary = nil },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := input
			changed(&candidate)
			if matched, err := p.MatchTOTPEnrollmentCustody(t.Context(), retained, seal(candidate), binding); matched || err == nil {
				t.Fatal("incompatible sealed native input matched the original TOTP custody")
			}
		})
	}
	foreign := retained
	foreign.IntentDigest[0]++
	if matched, err := p.MatchTOTPEnrollmentCustody(t.Context(), foreign, wire, binding); matched || err == nil {
		t.Fatal("changed request provenance accepted the original envelope")
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if matched, err := p.MatchTOTPEnrollmentCustody(canceled, retained, wire, binding); matched || !errors.Is(err, context.Canceled) {
		t.Fatal("canceled matcher did not preserve cancellation", err)
	}
}
