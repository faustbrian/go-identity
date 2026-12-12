package passwordpostgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

type passwordChangeRequestKeySubjectMatcher interface {
	MatchPasswordChangeRequestKeySubject(context.Context, kernel.RequestKeyPreparationBinding, []byte, identity.UserID) (bool, error)
}

// The trusted synthetic original uses the native wire type and real local
// envelope custody. It proves attribution, not issuance or caller admission.
func passwordChangeSubjectMatchOriginal(t *testing.T) (*keyedPasswordChangePhase, kernel.RequestKeyPreparationBinding, keyedPasswordChangeInput) {
	t.Helper()
	keys, err := keyring.New(map[string][]byte{"change-input": bytes.Repeat([]byte{80}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	crypto, err := envelope.NewService(keys)
	if err != nil {
		t.Fatal(err)
	}
	c := KeyedPasswordChangeConfig{RequestKeys: kernel.RequestKeyConfig{Namespace: "password-change-input", Policy: kernel.CommandQueryPolicy{PolicyVersion: 3}}, ActiveEnvelopeKeyID: "change-input", intentKey: func() [32]byte { return [32]byte{9} }}
	phase := &keyedPasswordChangePhase{service: &KeyedPasswordChangeService{native: &PasswordChangeService{}, crypto: crypto, config: func() KeyedPasswordChangeConfig { return c }, identity: [32]byte{1}}}
	op := replacementOperation()
	subject := identity.UserID("01K70ZJ34CWYGBDM2PWQX65QJ5")
	k := kernel.RequestKeyPreparationBinding{
		Namespace: c.RequestKeys.Namespace, PolicyVersion: 3, IntentDigest: [32]byte{2},
		Admission: kernel.RequestKeyAdmission{CommandID: "BgYGBgYGBgYGBgYGBgYGBg", FingerprintKeyVersion: 1},
		Scope:     kernel.RequestKeyScope{TenantID: "tenant", ActorID: identity.ActorID(subject), ActorKind: authorization.SubjectUser, Method: "POST", RouteID: op.OperationID},
		Feature:   kernel.FeatureRegistration{Contributor: phase.Descriptor(), Operation: op},
	}
	binding := identity.CommandBinding{
		CommandID: k.Admission.CommandID, TenantID: k.Scope.TenantID, UserID: subject, RecordID: "credential",
		ActorID: k.Scope.ActorID, ActorKind: k.Scope.ActorKind, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion,
		PolicyID: "password", PolicyVersion: 4, CorrelationID: string(k.Admission.CommandID),
	}
	if err := binding.ValidateFor(op); err != nil {
		t.Fatal("invalid synthetic original binding", err)
	}
	return phase, k, keyedPasswordChangeInput{Schema: 1, Binding: binding, OccurredAt: time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC), Proof: []byte("synthetic retained signed proof")}
}

func sealPasswordChangeSubjectInput(t *testing.T, phase *keyedPasswordChangePhase, k kernel.RequestKeyPreparationBinding, plain []byte) []byte {
	t.Helper()
	aad, err := phase.inputAAD(k)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := phase.seal(t.Context(), aad, plain)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { clear(wire) })
	return wire
}

func passwordChangeSubjectInputWire(t *testing.T, phase *keyedPasswordChangePhase, k kernel.RequestKeyPreparationBinding, original keyedPasswordChangeInput) []byte {
	t.Helper()
	plain, err := json.Marshal(original)
	defer clear(plain)
	if err != nil {
		t.Fatal(err)
	}
	return sealPasswordChangeSubjectInput(t, phase, k, plain)
}

func passwordChangeSubjectMatcher(t *testing.T, phase *keyedPasswordChangePhase) passwordChangeRequestKeySubjectMatcher {
	t.Helper()
	owner, ok := any(phase).(passwordChangeRequestKeySubjectMatcher)
	if !ok {
		t.Fatal("native password-change owner cannot classify its authenticated original subject")
	}
	return owner
}

func TestPasswordChangeRequestKeySubjectMatcherClassifiesWithoutLiveCaller(t *testing.T) {
	phase, k, input := passwordChangeSubjectMatchOriginal(t)
	defer clear(input.Proof)
	wire := passwordChangeSubjectInputWire(t, phase, k, input)
	owner := passwordChangeSubjectMatcher(t, phase)
	digest := sha256.Sum256(wire)
	for _, candidate := range []struct {
		name    string
		subject identity.UserID
		match   bool
	}{
		{"same original subject", input.Binding.UserID, true},
		{"another admitted subject", "01K70ZJ34CWYGBDM2PWQX65QJ6", false},
		{"original remains readable", input.Binding.UserID, true},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			matched, err := owner.MatchPasswordChangeRequestKeySubject(t.Context(), k, wire, candidate.subject)
			if err != nil || matched != candidate.match {
				t.Fatal("authenticated original subject classification changed", err)
			}
			if sha256.Sum256(wire) != digest {
				t.Fatal("subject classification changed caller-owned custody")
			}
		})
	}
}

func TestPasswordChangeRequestKeySubjectMatcherRetiresNativeBrowserCustody(t *testing.T) {
	bearer, k, input := passwordChangeSubjectMatchOriginal(t)
	defer clear(input.Proof)
	key, err := session.NewCSRFKey(1, bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	browser, err := NewCookieKeyedPasswordChangeService(bearer.service, []session.CSRFKey{key})
	if err != nil {
		t.Fatal(err)
	}
	cookie := &keyedPasswordChangePhase{service: browser.native()}
	cookieWire := passwordChangeSubjectInputWire(t, cookie, k, input)
	bearerWire := passwordChangeSubjectInputWire(t, bearer, k, input)
	if opened, err := bearer.openOriginalInput(t.Context(), k, cookieWire); err == nil {
		opened.clearTemporaryCustody()
		t.Fatal("ordinary bearer open accepted browser custody")
	}
	if opened, err := cookie.openOriginalInput(t.Context(), k, bearerWire); err == nil {
		opened.clearTemporaryCustody()
		t.Fatal("ordinary browser open accepted bearer custody")
	}
	retirement := &keyedPasswordChangePhase{service: bearer.service, cleanupCookieInput: true}
	for _, wire := range [][]byte{cookieWire, bearerWire} {
		matched, err := retirement.MatchPasswordChangeRequestKeySubject(t.Context(), k, wire, input.Binding.UserID)
		if err != nil || !matched {
			t.Fatal("retirement could not authenticate the issuing profile", err)
		}
		matched, err = retirement.MatchPasswordChangeRequestKeySubject(t.Context(), k, wire, "01K70ZJ34CWYGBDM2PWQX65QJ6")
		if err != nil || matched {
			t.Fatal("retirement misattributed the issuing profile", err)
		}
	}
}

func TestPasswordChangeRequestKeySubjectMatcherRejectsUnavailableCustody(t *testing.T) {
	phase, k, input := passwordChangeSubjectMatchOriginal(t)
	defer clear(input.Proof)
	wire := passwordChangeSubjectInputWire(t, phase, k, input)
	owner := passwordChangeSubjectMatcher(t, phase)
	for _, candidate := range []struct {
		name string
		wire []byte
	}{
		{"absent", nil}, {"malformed", []byte("not-an-envelope")}, {"oversized", make([]byte, maximumKeyedPasswordCustody+1)},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			matched, err := owner.MatchPasswordChangeRequestKeySubject(t.Context(), k, candidate.wire, input.Binding.UserID)
			if matched || !errors.Is(err, password.ErrPasswordWork) {
				t.Fatal("unavailable custody became a neutral classification", err)
			}
		})
	}
	for _, change := range []struct {
		name  string
		alter func(*kernel.RequestKeyPreparationBinding)
	}{
		{"tenant", func(k *kernel.RequestKeyPreparationBinding) { k.Scope.TenantID = "other" }},
		{"actor", func(k *kernel.RequestKeyPreparationBinding) { k.Scope.ActorID = "other" }},
		{"actor kind", func(k *kernel.RequestKeyPreparationBinding) { k.Scope.ActorKind = authorization.SubjectServiceAccount }},
		{"command", func(k *kernel.RequestKeyPreparationBinding) { k.Admission.CommandID = "CAgICAgICAgICAgICAgICA" }},
		{"intent", func(k *kernel.RequestKeyPreparationBinding) { k.IntentDigest[0]++ }},
		{"namespace", func(k *kernel.RequestKeyPreparationBinding) { k.Namespace = "other" }},
		{"operation", func(k *kernel.RequestKeyPreparationBinding) { k.Feature.Operation.SchemaVersion++ }},
	} {
		t.Run(change.name, func(t *testing.T) {
			foreign := k
			change.alter(&foreign)
			matched, err := owner.MatchPasswordChangeRequestKeySubject(t.Context(), foreign, wire, input.Binding.UserID)
			if matched || !errors.Is(err, password.ErrPasswordWork) {
				t.Fatal("foreign binding classified an original", err)
			}
		})
	}
	foreign := *phase.service
	foreign.identity[0]++
	matched, err := passwordChangeSubjectMatcher(t, &keyedPasswordChangePhase{service: &foreign}).MatchPasswordChangeRequestKeySubject(t.Context(), k, wire, input.Binding.UserID)
	if matched || !errors.Is(err, password.ErrPasswordWork) {
		t.Fatal("foreign configuration classified an original", err)
	}
	keys, err := keyring.New(map[string][]byte{"change-input": bytes.Repeat([]byte{81}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	foreign = *phase.service
	foreign.crypto, err = envelope.NewService(keys)
	if err != nil {
		t.Fatal(err)
	}
	matched, err = passwordChangeSubjectMatcher(t, &keyedPasswordChangePhase{service: &foreign}).MatchPasswordChangeRequestKeySubject(t.Context(), k, wire, input.Binding.UserID)
	if matched || !errors.Is(err, password.ErrPasswordWork) {
		t.Fatal("wrong key classified an original", err)
	}
}

func TestPasswordChangeRequestKeySubjectMatcherRejectsMalformedAuthenticatedInput(t *testing.T) {
	phase, k, input := passwordChangeSubjectMatchOriginal(t)
	defer clear(input.Proof)
	owner := passwordChangeSubjectMatcher(t, phase)
	for _, change := range []struct {
		name  string
		alter func(*keyedPasswordChangeInput)
	}{
		{"schema", func(i *keyedPasswordChangeInput) { i.Schema++ }},
		{"tenant", func(i *keyedPasswordChangeInput) { i.Binding.TenantID = "other" }},
		{"command", func(i *keyedPasswordChangeInput) { i.Binding.CommandID = "CAgICAgICAgICAgICAgICA" }},
		{"actor", func(i *keyedPasswordChangeInput) { i.Binding.ActorID = "other" }},
		{"subject is not self actor", func(i *keyedPasswordChangeInput) { i.Binding.UserID = "other" }},
		{"operation", func(i *keyedPasswordChangeInput) { i.Binding.SchemaVersion++ }},
		{"missing timestamp", func(i *keyedPasswordChangeInput) { i.OccurredAt = time.Time{} }},
	} {
		t.Run(change.name, func(t *testing.T) {
			foreign := input
			change.alter(&foreign)
			wire := passwordChangeSubjectInputWire(t, phase, k, foreign)
			matched, err := owner.MatchPasswordChangeRequestKeySubject(t.Context(), k, wire, input.Binding.UserID)
			if matched || !errors.Is(err, password.ErrPasswordWork) {
				t.Fatal("invalid authenticated input became a neutral classification", err)
			}
		})
	}
	t.Run("authenticated non-user actor", func(t *testing.T) {
		foreignKey, foreignInput := k, input
		foreignKey.Scope.ActorKind = authorization.SubjectServiceAccount
		foreignInput.Binding.ActorKind = foreignKey.Scope.ActorKind
		wire := passwordChangeSubjectInputWire(t, phase, foreignKey, foreignInput)
		matched, err := owner.MatchPasswordChangeRequestKeySubject(t.Context(), foreignKey, wire, input.Binding.UserID)
		if matched || !errors.Is(err, password.ErrPasswordWork) {
			t.Fatal("non-user actor classified self-service original custody", err)
		}
	})
	plain, err := json.Marshal(input)
	defer clear(plain)
	if err != nil {
		t.Fatal(err)
	}
	for _, candidate := range []struct {
		name  string
		plain []byte
	}{
		{"unknown field", append(bytes.Clone(plain[:len(plain)-1]), []byte(`,"Unknown":true}`)...)},
		{"duplicate field", append(bytes.Clone(plain[:len(plain)-1]), []byte(`,"Schema":1}`)...)},
		{"noncanonical whitespace", append([]byte(" "), plain...)},
		{"trailing value", append(bytes.Clone(plain), []byte(`{}`)...)},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			defer clear(candidate.plain)
			wire := sealPasswordChangeSubjectInput(t, phase, k, candidate.plain)
			matched, err := owner.MatchPasswordChangeRequestKeySubject(t.Context(), k, wire, input.Binding.UserID)
			if matched || !errors.Is(err, password.ErrPasswordWork) {
				t.Fatal("noncanonical authenticated input classified an original", err)
			}
		})
	}
}

func TestPasswordChangeRequestKeySubjectMatcherPreservesCancellationAndRejectsIncompleteOwner(t *testing.T) {
	phase, k, input := passwordChangeSubjectMatchOriginal(t)
	defer clear(input.Proof)
	wire := passwordChangeSubjectInputWire(t, phase, k, input)
	for _, candidate := range []*keyedPasswordChangePhase{nil, {}, {service: &KeyedPasswordChangeService{}}, {service: &KeyedPasswordChangeService{config: phase.service.config}}} {
		matched, err := passwordChangeSubjectMatcher(t, candidate).MatchPasswordChangeRequestKeySubject(t.Context(), k, wire, input.Binding.UserID)
		if matched || !errors.Is(err, password.ErrPasswordWork) {
			t.Fatal("incomplete owner classified an original", err)
		}
	}
	owner := passwordChangeSubjectMatcher(t, phase)
	for _, subject := range []identity.UserID{"", "invalid subject", "\xff"} {
		matched, err := owner.MatchPasswordChangeRequestKeySubject(t.Context(), k, wire, subject)
		if matched || !errors.Is(err, password.ErrPasswordWork) {
			t.Fatal("invalid subject became a neutral classification", err)
		}
	}
	matched, err := owner.MatchPasswordChangeRequestKeySubject(nil, k, wire, input.Binding.UserID)
	if matched || !errors.Is(err, password.ErrPasswordWork) {
		t.Fatal("nil context classified an original", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	matched, err = owner.MatchPasswordChangeRequestKeySubject(ctx, k, wire, input.Binding.UserID)
	if matched || !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation was not preserved", err)
	}
}
