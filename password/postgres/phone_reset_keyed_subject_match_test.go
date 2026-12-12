package passwordpostgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

type phoneResetRequestKeySubjectMatcher interface {
	MatchPhonePasswordResetRequestKeySubject(context.Context, kernel.RequestKeyPreparationBinding, []byte, identity.UserID) (bool, error)
}

func TestPhoneResetRequestKeySubjectMatcherObservationRequiresNativeService(t *testing.T) {
	for _, owner := range []*PhonePasswordResetRequestService{nil, {}, {read: func() *phoneResetRequestService { return nil }}} {
		result, err := owner.ObserveHistoricalResetRequestInput(t.Context(), nil, kernel.UserAnonymizeCascadeScope{}, kernel.UserAnonymizePhoneResetRequestInputSelection{}, "")
		if result != 0 || !errors.Is(err, password.ErrPasswordWork) {
			t.Fatal("historical observation accepted an unavailable native owner", err)
		}
	}
}

// Borrow the native request/intent fixture and envelope implementation. This
// trusted synthetic original proves classification, not issuance or admission.
func phoneResetSubjectMatchOriginal(t *testing.T) (*phoneResetKeyPhase, kernel.RequestKeyPreparationBinding, []byte, identity.UserID) {
	t.Helper()
	request := phoneResetLocaleIntentRequest(t)
	keys, err := keyring.New(map[string][]byte{"phone-input": bytes.Repeat([]byte{78}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	crypto, err := envelope.NewService(keys)
	if err != nil {
		t.Fatal(err)
	}
	service := &phoneResetRequestService{
		primary: &SigninService{c: SigninConfig{PolicyID: "login"}}, crypto: crypto, profile: [32]byte{1},
		c: PhonePasswordResetRequestConfig{
			RequestKeys: kernel.RequestKeyConfig{Namespace: "phone-reset-input", Policy: kernel.CommandQueryPolicy{PolicyVersion: 3}},
			IntentKey:   [32]byte{2}, Delivery: SignupDeliveryConfig{Locales: []string{"en"}},
		},
	}
	intent, err := service.requestIntent(request)
	if err != nil {
		t.Fatal(err)
	}
	fields, _ := intent.Fields()
	op := phoneResetRequestOperation()
	k := kernel.RequestKeyPreparationBinding{
		Namespace: "phone-reset-input", PolicyVersion: 3, IntentDigest: [32]byte{1},
		Admission: kernel.RequestKeyAdmission{CommandID: "BgYGBgYGBgYGBgYGBgYGBg", FingerprintKeyVersion: 1},
		Scope: kernel.RequestKeyScope{TenantID: request.TenantID, ActorID: identity.ActorID(request.Caller.Request.Subject.ID),
			ActorKind: authorization.SubjectServiceAccount, Method: "POST", RouteID: op.OperationID},
		Feature: kernel.FeatureRegistration{Contributor: phoneVerificationDescriptor(), Operation: op},
	}
	subject := identity.UserID("01K70ZJ34CWYGBDM2PWQX65QJ5")
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	binding := identity.CommandBinding{
		CommandID: k.Admission.CommandID, TenantID: k.Scope.TenantID, UserID: subject, RecordID: string(k.Admission.CommandID),
		ActorID: k.Scope.ActorID, ActorKind: k.Scope.ActorKind, OperationID: op.OperationID,
		SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: "login", PolicyVersion: k.PolicyVersion,
		CorrelationID: string(k.Admission.CommandID),
	}
	if err := binding.ValidateFor(op); err != nil {
		t.Fatal("invalid synthetic original binding", err)
	}
	original := phoneResetStoredInput{
		Schema: 1, Spec: identity.FeatureCommandSpec{Binding: binding, Operation: op},
		Flow:       phoneResetStoredFlow{TenantID: binding.TenantID, Policy: "login", PolicyVersion: 3, Action: op.OperationID},
		Recipient:  resetStoredRecipient{User: identity.User{ID: subject, TenantID: binding.TenantID, Status: identity.StatusActive, Version: 1}},
		Credential: resetStoredCredential(kernel.CredentialAdmission{Credential: identity.CredentialRef{UserID: subject}}),
		Factor:     mfapg.TOTPFactorMetadata{TenantID: binding.TenantID, UserID: subject}, FactorEnvelope: []byte("synthetic retained factor custody"),
		ObservedAt: now, SMSObservedAt: now, RequestInput: fields,
	}
	plain, err := json.Marshal(original)
	defer clear(plain)
	if err != nil {
		t.Fatal(err)
	}
	aad, err := service.inputAAD(k)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := crypto.Encrypt(t.Context(), envelope.EncryptRequest{Plaintext: plain, KeyReference: "phone-input", Context: aad})
	if err != nil {
		t.Fatal(err)
	}
	wire, err := sealed.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { clear(wire) })
	opened, err := service.openOriginalInput(t.Context(), k, wire)
	defer clear(opened.FactorEnvelope)
	if err != nil || opened.Spec.Binding.UserID != subject {
		t.Fatal("native opener rejected trusted synthetic original", err)
	}
	return &phoneResetKeyPhase{service: service}, k, wire, subject
}

func TestPhoneResetRequestKeySubjectMatcherClassifiesAuthenticatedOriginal(t *testing.T) {
	phase, binding, wire, subject := phoneResetSubjectMatchOriginal(t)
	owner, ok := any(phase).(phoneResetRequestKeySubjectMatcher)
	if !ok {
		t.Fatal("native keyed preparer cannot classify its authenticated original recipient")
	}
	original := sha256.Sum256(wire)
	for _, candidate := range []struct {
		name    string
		subject identity.UserID
		match   bool
	}{
		{"same original recipient", subject, true},
		{"different recipient", "01K70ZJ34CWYGBDM2PWQX65QJ6", false},
		{"same original remains readable", subject, true},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			matched, err := owner.MatchPhonePasswordResetRequestKeySubject(t.Context(), binding, wire, candidate.subject)
			if err != nil || matched != candidate.match {
				t.Fatal("authenticated original recipient classification changed", err)
			}
			if sha256.Sum256(wire) != original {
				t.Fatal("recipient classification changed caller-owned original custody")
			}
		})
	}
}

func TestPhoneResetRequestKeySubjectMatcherUnknownIsNeverNeutral(t *testing.T) {
	phase, binding, wire, subject := phoneResetSubjectMatchOriginal(t)
	owner, ok := any(phase).(phoneResetRequestKeySubjectMatcher)
	if !ok {
		t.Fatal("native keyed preparer cannot classify its authenticated original recipient")
	}
	for _, input := range []struct {
		name string
		wire []byte
	}{
		{"absent original", nil},
		{"malformed original", []byte("not-an-envelope")},
	} {
		t.Run(input.name, func(t *testing.T) {
			matched, err := owner.MatchPhonePasswordResetRequestKeySubject(t.Context(), binding, input.wire, subject)
			if matched || !errors.Is(err, password.ErrPasswordWork) {
				t.Fatal("unknown original became a neutral classification", err)
			}
		})
	}
	for _, candidate := range []identity.UserID{"", "invalid subject", identity.UserID(strings.Repeat("u", 129)), "\xff"} {
		matched, err := owner.MatchPhonePasswordResetRequestKeySubject(t.Context(), binding, wire, candidate)
		if matched || !errors.Is(err, password.ErrPasswordWork) {
			t.Fatal("invalid supplied subject became a neutral classification", err)
		}
	}
	for _, variant := range []struct {
		name   string
		change func(*kernel.RequestKeyPreparationBinding)
	}{
		{"wrong tenant", func(k *kernel.RequestKeyPreparationBinding) { k.Scope.TenantID = "other-tenant" }},
		{"wrong command", func(k *kernel.RequestKeyPreparationBinding) { k.Admission.CommandID = "CAgICAgICAgICAgICAgICA" }},
		{"wrong intent binding", func(k *kernel.RequestKeyPreparationBinding) { k.IntentDigest[0]++ }},
		{"wrong namespace", func(k *kernel.RequestKeyPreparationBinding) { k.Namespace = "other-input" }},
		{"wrong operation", func(k *kernel.RequestKeyPreparationBinding) { k.Feature.Operation.SchemaID = "other-schema" }},
	} {
		t.Run(variant.name, func(t *testing.T) {
			foreign := binding
			variant.change(&foreign)
			matched, err := owner.MatchPhonePasswordResetRequestKeySubject(t.Context(), foreign, wire, subject)
			if matched || !errors.Is(err, password.ErrPasswordWork) {
				t.Fatal("foreign original binding became a neutral classification", err)
			}
		})
	}
	foreign := *phase.service
	foreign.profile[0]++
	foreignOwner := any(&phoneResetKeyPhase{service: &foreign}).(phoneResetRequestKeySubjectMatcher)
	matched, err := foreignOwner.MatchPhonePasswordResetRequestKeySubject(t.Context(), binding, wire, subject)
	if matched || !errors.Is(err, password.ErrPasswordWork) {
		t.Fatal("foreign configuration became a neutral classification", err)
	}
	wrongKeys, err := keyring.New(map[string][]byte{"phone-input": bytes.Repeat([]byte{79}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	foreign = *phase.service
	foreign.crypto, err = envelope.NewService(wrongKeys)
	if err != nil {
		t.Fatal(err)
	}
	foreignOwner = any(&phoneResetKeyPhase{service: &foreign}).(phoneResetRequestKeySubjectMatcher)
	matched, err = foreignOwner.MatchPhonePasswordResetRequestKeySubject(t.Context(), binding, wire, subject)
	if matched || !errors.Is(err, password.ErrPasswordWork) {
		t.Fatal("unreadable original ciphertext became a neutral classification", err)
	}
}

func TestPhoneResetRequestKeySubjectMatcherRejectsIncompleteOwnerAndCancellation(t *testing.T) {
	phase, binding, wire, subject := phoneResetSubjectMatchOriginal(t)
	for _, candidate := range []*phoneResetKeyPhase{nil, {}, {service: &phoneResetRequestService{}}} {
		owner, ok := any(candidate).(phoneResetRequestKeySubjectMatcher)
		if !ok {
			t.Fatal("native keyed preparer cannot classify its authenticated original recipient")
		}
		matched, err := owner.MatchPhonePasswordResetRequestKeySubject(t.Context(), binding, wire, subject)
		if matched || !errors.Is(err, password.ErrPasswordWork) {
			t.Fatal("incomplete original owner became a neutral classification", err)
		}
	}
	owner := any(phase).(phoneResetRequestKeySubjectMatcher)
	matched, err := owner.MatchPhonePasswordResetRequestKeySubject(nil, binding, wire, subject)
	if matched || !errors.Is(err, password.ErrPasswordWork) {
		t.Fatal("nil context classified an original", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	matched, err = owner.MatchPhonePasswordResetRequestKeySubject(ctx, binding, wire, subject)
	if matched || !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled original classification lost the context failure", err)
	}
}
