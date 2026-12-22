package session

import (
	"encoding/json"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

// newPhoneOTPMFACacheFixture seals a genuine SMS-code primary plus TOTP
// admission through the real codec. Its plaintext is then altered per case.
func newPhoneOTPMFACacheFixture(t *testing.T) deviceCacheFixture {
	t.Helper()
	spec, factor := passwordMFARecordFixture(t)
	f, _ := factor.Bindings()
	spec.Authentication = AuthenticationMetadata{Kind: AuthenticationOTP}
	primary, err := NewOTPAuthentication(OTPAuthenticationSpec{CommandID: f.PrimaryCommandID, SendCommandID: "AgICAgICAgICAgICAgICAg", ChallengeID: "challenge", AttemptID: "CQkJCQkJCQkJCQkJCQkJCQ", IdentifierID: "01ARZ3NDEKTSV4RRFFQ69G5FAV", IdentifierKind: identity.IdentifierPhone, IdentifierVersion: 3, VerificationVersion: 4, AuthenticatedAt: spec.IssuedAt.Add(-4 * time.Minute), ValidUntil: f.ValidUntil})
	if err != nil {
		t.Fatal(err)
	}
	key, _ := NewDigestKey(1, make([]byte, 32))
	token, _ := NewToken(32)
	spec.Lookup, err = token.Digest(key, string(spec.TenantID))
	if err != nil {
		t.Fatal(err)
	}
	record, err := NewSessionWithOTPMFA(spec, primary, factor)
	if err != nil {
		t.Fatal(err)
	}
	clock := &deviceIssueClock{now: spec.IssuedAt.Add(time.Second)}
	reader := &deviceCacheReader{observation: SessionObservation{Session: record, Current: spec.Authority, Active: true, ReadStartedAt: clock.now, ValidUntil: clock.now.Add(20 * time.Second)}}
	config := ServiceConfig{Profile: StorageStatefulOpaque, Audience: spec.Audience, Clock: clock, MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []DigestKey{key}}
	service, err := NewSelectedProfileSessionService(reader, config, []AuthenticationKind{AuthenticationOTP, AuthenticationVerified}, "phone-otp-mfa")
	if err != nil {
		t.Fatal(err)
	}
	credential, _ := NewCredential(CredentialBearer, token)
	request := GetRequest{TenantID: spec.TenantID, Credential: credential}
	original, err := service.Get(t.Context(), request)
	if err != nil || !original.Authenticated {
		t.Fatal("genuine phone OTP MFA admission denied", err)
	}
	keys, _ := keyring.New(map[string][]byte{"cache": make([]byte, 32)})
	crypto, _ := envelope.NewService(keys)
	codec, err := NewEncryptedCacheCodec(service, crypto, EncryptedCacheConfig{Issuer: "issuer", Environment: "test", DeploymentEpoch: 1, KeyReference: "cache", MaximumAge: 5 * time.Minute, MaximumBytes: 32768})
	if err != nil {
		t.Fatal(err)
	}
	blob, err := codec.Seal(t.Context(), original)
	if err != nil {
		t.Fatal("genuine admission could not seal", err)
	}
	return deviceCacheFixture{codec, request, clock, reader, original, blob, TrustedDeviceAuthenticationSpec{}}
}

func TestPhoneOTPMFAEncryptedCacheRejectsSchemaConfusion(t *testing.T) {
	f := newPhoneOTPMFACacheFixture(t)
	plain := f.plaintext(t)
	var original cacheRecord
	if err := json.Unmarshal(plain, &original); err != nil {
		t.Fatal(err)
	}
	if original.Schema != 15 || original.OTP == nil || original.MFA == nil {
		t.Fatal("phone OTP MFA did not use its closed schema", original.Schema)
	}
	if got, err := f.codec.Get(t.Context(), f.request, f.encrypt(t, append([]byte(nil), plain...))); err != nil || !got.Authenticated {
		t.Fatal("unaltered phone OTP MFA blob did not restore", err)
	}
	f.reader.unavailable = true
	for name, change := range map[string]func(*cacheRecord){
		"schema-3-with-mfa":     func(r *cacheRecord) { r.Schema = 3 },
		"schema-15-without-mfa": func(r *cacheRecord) { r.MFA = nil },
		"schema-15-verified": func(r *cacheRecord) {
			r.Session.Authentication.Kind = AuthenticationVerified
		},
		"schema-15-continuation": func(r *cacheRecord) { r.Continuation = &CredentialContinuationSpec{} },
		"schema-16-without-csrf": func(r *cacheRecord) { r.Schema = 16 },
		"single-factor-relabel": func(r *cacheRecord) {
			r.Schema, r.MFA = 3, nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			var altered cacheRecord
			if err := json.Unmarshal(plain, &altered); err != nil {
				t.Fatal(err)
			}
			change(&altered)
			bad, err := json.Marshal(altered)
			if err != nil {
				t.Fatal(err)
			}
			if got, e := f.codec.Get(t.Context(), f.request, f.encrypt(t, bad)); got.Authenticated || e != ErrUnavailable {
				t.Fatal("confused phone OTP MFA cache schema authenticated", e)
			}
		})
	}
}
