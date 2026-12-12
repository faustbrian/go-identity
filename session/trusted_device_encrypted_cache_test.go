package session

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

type deviceCacheReader struct {
	observation SessionObservation
	unavailable bool
	reads       int
}

func (f deviceCacheFixture) plaintext(t *testing.T) []byte {
	t.Helper()
	sealed, err := envelope.ParseEnvelope(f.blob)
	if err != nil {
		t.Fatal(err)
	}
	aad, err := f.codec.additionalData(f.request.TenantID)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := f.codec.crypto.Decrypt(t.Context(), envelope.DecryptRequest{Envelope: sealed, Context: aad})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { clear(plain) })
	return plain
}

func (f deviceCacheFixture) encrypt(t *testing.T, plain []byte) []byte {
	t.Helper()
	defer clear(plain)
	aad, err := f.codec.additionalData(f.request.TenantID)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := f.codec.crypto.Encrypt(t.Context(), envelope.EncryptRequest{Plaintext: plain, KeyReference: f.codec.config.KeyReference, Context: aad})
	if err != nil {
		t.Fatal(err)
	}
	wire, err := sealed.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func (r *deviceCacheReader) ObserveSession(context.Context, SessionLookup) (SessionObservation, error) {
	r.reads++
	if r.unavailable {
		return SessionObservation{}, ErrUnavailable
	}
	return r.observation, nil
}

type deviceCacheFixture struct {
	codec    *EncryptedCacheCodec
	request  GetRequest
	clock    *deviceIssueClock
	reader   *deviceCacheReader
	original GetResult
	blob     []byte
	history  TrustedDeviceAuthenticationSpec
}

func newDeviceCacheFixture(t *testing.T, csrf bool) deviceCacheFixture {
	t.Helper()
	spec, history := trustedDeviceSessionFixture(t)
	key, err := NewDigestKey(1, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	token, err := NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	spec.Lookup, err = token.Digest(key, string(spec.TenantID))
	if err != nil {
		t.Fatal(err)
	}
	device, err := NewTrustedDeviceAuthentication(history)
	if err != nil {
		t.Fatal(err)
	}
	record, err := NewSessionWithTrustedDevice(spec, device)
	transport := CredentialBearer
	if csrf {
		state, e := NewCSRFState(CSRFStateSpec{Binding: CSRFBinding{TenantID: spec.TenantID, SessionID: spec.SessionID, SessionVersion: spec.Version}, KeyVersion: 1, Digest: [32]byte{7}})
		if e != nil {
			t.Fatal(e)
		}
		record, err = NewSessionWithTrustedDeviceAndCSRF(spec, device, state)
		transport = CredentialCookie
	}
	if err != nil {
		t.Fatal(err)
	}
	clock := &deviceIssueClock{now: history.ValidUntil.Add(time.Second)}
	reader := &deviceCacheReader{observation: SessionObservation{Session: record, Current: spec.Authority, Active: true, ReadStartedAt: clock.now, ValidUntil: clock.now.Add(20 * time.Second)}}
	config := ServiceConfig{Profile: StorageStatefulOpaque, Audience: spec.Audience, Clock: clock, MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []DigestKey{key}}
	service, err := NewSelectedProfileSessionService(reader, config, []AuthenticationKind{AuthenticationVerified, AuthenticationTrustedDevice}, "password-and-trusted-device")
	if err != nil {
		t.Fatal(err)
	}
	credential, err := NewCredential(transport, token)
	if err != nil {
		t.Fatal(err)
	}
	request := GetRequest{TenantID: spec.TenantID, Credential: credential}
	original, err := service.Get(t.Context(), request)
	if err != nil || !original.Authenticated {
		t.Fatal("genuine primary admission denied", err)
	}
	keys, err := keyring.New(map[string][]byte{"cache": make([]byte, 32)})
	if err != nil {
		t.Fatal(err)
	}
	crypto, err := envelope.NewService(keys)
	if err != nil {
		t.Fatal(err)
	}
	profile := EncryptedCacheConfig{Issuer: "issuer", Environment: "test", DeploymentEpoch: 1, KeyReference: "cache", MaximumAge: 5 * time.Minute, MaximumBytes: 32768}
	codec, err := NewEncryptedCacheCodec(service, crypto, profile)
	if err != nil {
		t.Fatal(err)
	}
	blob, err := codec.Seal(t.Context(), original)
	if err != nil {
		t.Fatal("genuine admission could not seal", err)
	}
	return deviceCacheFixture{codec, request, clock, reader, original, blob, history}
}

func TestTrustedDeviceEncryptedCacheRestartPreservesHistoryAndExclusiveDeadline(t *testing.T) {
	for _, csrf := range []bool{false, true} {
		name := "bearer"
		if csrf {
			name = "cookie-csrf"
		}
		t.Run(name, func(t *testing.T) {
			f := newDeviceCacheFixture(t, csrf)
			service, err := NewSelectedProfileSessionService(f.reader, f.codec.service.config, []AuthenticationKind{AuthenticationVerified, AuthenticationTrustedDevice}, "password-and-trusted-device")
			if err != nil {
				t.Fatal(err)
			}
			restarted, err := NewEncryptedCacheCodec(service, f.codec.crypto, f.codec.config)
			if err != nil {
				t.Fatal(err)
			}
			f.reader.unavailable = true
			f.clock.now = f.original.ValidUntil().Add(-time.Nanosecond)
			warm, err := restarted.Get(t.Context(), f.request, f.blob)
			if err != nil || !warm.Authenticated || f.reader.reads != 1 {
				t.Fatal("restart discarded genuine historical device admission", err)
			}
			before, _ := f.original.Session.Bindings()
			after, _ := warm.Session.Bindings()
			authorityBefore, _ := before.Authority.Bindings()
			authorityAfter, _ := after.Authority.Bindings()
			rememberBefore, _ := before.Remember.Bindings()
			rememberAfter, _ := after.Remember.Bindings()
			retainedHistory, err := warm.Session.TrustedDeviceAuthentication().Bindings()
			if err != nil || retainedHistory != f.history || authorityBefore != authorityAfter || rememberBefore != rememberAfter {
				t.Fatal("cache changed history, authority or remember policy", err)
			}
			after.Authority, after.Remember = before.Authority, before.Remember
			csrfBefore, _ := f.original.Session.CSRFState().Bindings()
			csrfAfter, _ := warm.Session.CSRFState().Bindings()
			lifetime, err := warm.Session.Lifetime(f.clock.now)
			if err != nil || after != before || csrfBefore != csrfAfter || lifetime.Fresh || after.Authentication.Proof.Assurance != auth.AssuranceSingleFactor || warm.Session.MFAAuthentication() != (MFAAuthentication{}) {
				t.Fatal("cache lost original projection or conferred fresh-factor assurance", err)
			}
			if !warm.ValidUntil().Equal(f.original.ValidUntil()) || warm.ValidUntil().After(f.reader.observation.ReadStartedAt.Add(20*time.Second)) {
				t.Fatal("cache reset source admission deadline")
			}
			promoted, err := restarted.Seal(t.Context(), warm)
			if err != nil {
				t.Fatal(err)
			}
			f.clock.now = f.original.ValidUntil()
			if got, e := restarted.Get(t.Context(), f.request, promoted); got.Authenticated || e != ErrUnavailable || f.reader.reads != 2 {
				t.Fatal("promoted device cache survived exclusive source expiry", e)
			}
		})
	}
}

func TestTrustedDeviceEncryptedCacheRequiresSelectedScopeAndOriginalBearer(t *testing.T) {
	f := newDeviceCacheFixture(t, true)
	f.reader.unavailable = true
	for name, change := range map[string]func(*EncryptedCacheConfig, *ServiceConfig){
		"issuer":      func(p *EncryptedCacheConfig, _ *ServiceConfig) { p.Issuer = "other" },
		"environment": func(p *EncryptedCacheConfig, _ *ServiceConfig) { p.Environment = "other" },
		"epoch":       func(p *EncryptedCacheConfig, _ *ServiceConfig) { p.DeploymentEpoch++ },
		"audience":    func(_ *EncryptedCacheConfig, s *ServiceConfig) { s.Audience = "other" },
	} {
		t.Run(name, func(t *testing.T) {
			profile, config := f.codec.config, f.codec.service.config
			change(&profile, &config)
			service, err := NewSelectedProfileSessionService(f.reader, config, []AuthenticationKind{AuthenticationVerified, AuthenticationTrustedDevice}, "password-and-trusted-device")
			if err != nil {
				t.Fatal(err)
			}
			codec, err := NewEncryptedCacheCodec(service, f.codec.crypto, profile)
			if err != nil {
				t.Fatal(err)
			}
			if got, e := codec.Get(t.Context(), f.request, f.blob); got.Authenticated || e != ErrUnavailable {
				t.Fatal("foreign cache scope authenticated", e)
			}
		})
	}
	plain := f.plaintext(t)
	legacy, err := NewSessionService(f.reader, f.codec.service.config)
	if err != nil {
		t.Fatal(err)
	}
	unselected, err := NewSelectedProfileSessionService(f.reader, f.codec.service.config, []AuthenticationKind{AuthenticationVerified}, "password-and-trusted-device")
	if err != nil {
		t.Fatal(err)
	}
	otherProfile, err := NewSelectedProfileSessionService(f.reader, f.codec.service.config, []AuthenticationKind{AuthenticationVerified, AuthenticationTrustedDevice}, "other-profile")
	if err != nil {
		t.Fatal(err)
	}
	for _, service := range []*SessionService{legacy, unselected, otherProfile} {
		codec, e := NewEncryptedCacheCodec(service, f.codec.crypto, f.codec.config)
		if e != nil {
			t.Fatal(e)
		}
		if got, e := codec.Get(t.Context(), f.request, f.blob); got.Authenticated || e != ErrUnavailable {
			t.Fatal("unselected or different-profile reader reused device admission", e)
		}
		if service != otherProfile && codec.restore(plain, f.request.TenantID).state != nil {
			t.Fatal("unselected reader reconstructed positive device custody")
		}
	}
	otherToken, err := NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	foreignCredential, err := NewCredential(f.request.Credential.kind, otherToken)
	if err != nil {
		t.Fatal(err)
	}
	otherTransport, err := NewCredential(CredentialBearer, f.request.Credential.token)
	if err != nil {
		t.Fatal(err)
	}
	for name, request := range map[string]GetRequest{
		"tenant":    {TenantID: "other", Credential: f.request.Credential},
		"bearer":    {TenantID: f.request.TenantID, Credential: foreignCredential},
		"transport": {TenantID: f.request.TenantID, Credential: otherTransport},
	} {
		t.Run(name, func(t *testing.T) {
			if got, e := f.codec.Get(t.Context(), request, f.blob); got.Authenticated || e != ErrUnavailable {
				t.Fatal("substituted credential custody authenticated", e)
			}
		})
	}
}

func TestTrustedDeviceEncryptedCacheRejectsIncompleteOrAmbiguousHistory(t *testing.T) {
	f := newDeviceCacheFixture(t, false)
	plain := f.plaintext(t)
	var original cacheRecord
	if err := json.Unmarshal(plain, &original); err != nil {
		t.Fatal(err)
	}
	if original.Schema != 13 || original.TrustedDevice == nil {
		t.Fatal("device history did not use its closed schema")
	}
	f.reader.unavailable = true
	for name, change := range map[string]func(*cacheRecord){
		"missing device":       func(r *cacheRecord) { r.TrustedDevice = nil },
		"retained schema":      func(r *cacheRecord) { r.Schema = 1 },
		"csrf schema mismatch": func(r *cacheRecord) { r.Schema = 14 },
		"relabeled password":   func(r *cacheRecord) { r.Session.Authentication.Kind = AuthenticationVerified },
		"foreign account":      func(r *cacheRecord) { r.TrustedDevice.UserID = "other" },
		"changed primary":      func(r *cacheRecord) { r.TrustedDevice.PrimaryCommandID = r.TrustedDevice.DeviceID },
		"changed factor":       func(r *cacheRecord) { r.TrustedDevice.FactorAuthorityVersion++ },
		"fresh factor uplift": func(r *cacheRecord) {
			r.Session.Authentication.Proof.Assurance = auth.AssuranceMultiFactor
		},
		"mixed factor": func(r *cacheRecord) {
			_, factor := passwordMFARecordFixture(t)
			value, _ := factor.Bindings()
			r.MFA = &value
		},
		"mixed continuation": func(r *cacheRecord) { r.Continuation = &CredentialContinuationSpec{} },
		"source deadline extended": func(r *cacheRecord) {
			r.Until = r.AcceptedAt.Add(20*time.Second + time.Nanosecond)
		},
		"stored before admission": func(r *cacheRecord) { r.StoredAt = r.AcceptedAt.Add(-time.Nanosecond) },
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
			wire := f.encrypt(t, bad)
			before := f.reader.reads
			if got, e := f.codec.Get(t.Context(), f.request, wire); got.Authenticated || e != ErrUnavailable || f.reader.reads != before+1 {
				t.Fatal("invalid authenticated device projection bypassed primary", e)
			}
		})
	}
	for name, bad := range map[string][]byte{
		"duplicate device": bytes.Replace(plain, []byte(`"TrustedDevice":{`), []byte(`"TrustedDevice":null,"TrustedDevice":{`), 1),
		"trailing object":  append(append([]byte(nil), plain...), []byte(`{}`)...),
		"short digest":     bytes.Replace(plain, []byte(`"ContinuationScopeDigest":[1,0,`), []byte(`"ContinuationScopeDigest":[1,`), 1),
	} {
		t.Run(name, func(t *testing.T) {
			if bytes.Equal(bad, plain) {
				t.Fatal("malformed history fixture did not change")
			}
			if got, e := f.codec.Get(t.Context(), f.request, f.encrypt(t, bad)); got.Authenticated || e != ErrUnavailable {
				t.Fatal("noncanonical history authenticated", e)
			}
		})
	}
}

func TestTrustedDeviceEncryptedCacheTightenedAgeCannotBeRenewed(t *testing.T) {
	f := newDeviceCacheFixture(t, false)
	profile := f.codec.config
	profile.MaximumAge = time.Second
	short, err := NewEncryptedCacheCodec(f.codec.service, f.codec.crypto, profile)
	if err != nil {
		t.Fatal(err)
	}
	f.reader.unavailable = true
	f.clock.now = f.clock.now.Add(time.Second - time.Nanosecond)
	warm, err := short.Get(t.Context(), f.request, f.blob)
	if err != nil || !warm.Authenticated || !warm.ValidUntil().Equal(f.reader.observation.ReadStartedAt.Add(time.Second)) {
		t.Fatal("tightened cache age did not cap original storage time", err)
	}
	promoted, err := short.Seal(t.Context(), warm)
	if err != nil {
		t.Fatal(err)
	}
	f.clock.now = warm.ValidUntil()
	if got, e := f.codec.Get(t.Context(), f.request, promoted); got.Authenticated || e != ErrUnavailable {
		t.Fatal("promotion or wider profile reset shortened deadline", e)
	}
}

func TestTrustedDeviceEncryptedCacheSealRequiresUnchangedSameServiceCustody(t *testing.T) {
	f := newDeviceCacheFixture(t, false)
	fabricated := GetResult{Authenticated: true, Session: f.original.Session}
	if wire, err := f.codec.Seal(t.Context(), fabricated); wire != nil || err != ErrUnauthenticated {
		t.Fatal("fabricated device admission sealed", err)
	}
	altered := f.original
	spec, err := altered.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	history := f.history
	history.DeviceVersion++
	device, err := NewTrustedDeviceAuthentication(history)
	if err != nil {
		t.Fatal(err)
	}
	altered.Session, err = NewSessionWithTrustedDevice(spec, device)
	if err != nil {
		t.Fatal(err)
	}
	if wire, err := f.codec.Seal(t.Context(), altered); wire != nil || err != ErrUnauthenticated {
		t.Fatal("substituted historical device generation sealed", err)
	}
	other, err := NewSelectedProfileSessionService(f.reader, f.codec.service.config, []AuthenticationKind{AuthenticationVerified, AuthenticationTrustedDevice}, "password-and-trusted-device")
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := NewEncryptedCacheCodec(other, f.codec.crypto, f.codec.config)
	if err != nil {
		t.Fatal(err)
	}
	if wire, err := foreign.Seal(t.Context(), f.original); wire != nil || err != ErrUnauthenticated {
		t.Fatal("foreign service custody sealed", err)
	}
	f.clock.now = f.original.ValidUntil()
	if wire, err := f.codec.Seal(t.Context(), f.original); wire != nil || err != ErrUnauthenticated {
		t.Fatal("expired device custody sealed", err)
	}

	f.reader.observation.ReadStartedAt = f.clock.now
	f.reader.observation.ValidUntil = f.clock.now.Add(20 * time.Second)
	got, err := f.codec.Get(t.Context(), f.request, f.blob)
	if err != nil || !got.Authenticated || f.reader.reads != 2 || !got.ValidUntil().After(f.original.ValidUntil()) {
		t.Fatal("stale encrypted cache did not use fresh healthy primary observation", err)
	}
	retained, err := got.Session.TrustedDeviceAuthentication().Bindings()
	if err != nil || retained != f.history {
		t.Fatal("primary fallback changed historical provenance", err)
	}
}
